"""
Celery task: full PCAP/session analysis pipeline.
  1. Read packets (dpkt — full DPI)
  2. Session reconstruction (HTTP, DNS, TLS)
  3. Flow aggregation (5-tuple bidirectional flows)
  4. Signature detection (22 YAML + built-in rules + threat intel)
  5. Beaconing correlation across all session flows
  6. ML anomaly ensemble (IF + LOF + behavioral) + classifier
  7. Persist to PostgreSQL
  8. Cache session reconstruction results + IO graph
"""
import logging
import json
import os
from datetime import datetime, timezone
from sqlalchemy import func
from app.celery_app import celery_app
from app.database import SessionLocal
from app.models.packet_flow import PacketFlow, CaptureSession
from app.models.alert import Alert, AttackCategory, AlertSeverity, DetectionMethod
from app.capture.pcap_reader import read_pcap_dpkt
from app.capture.session_reconstructor import SessionReconstructor
from app.processing.flow_aggregator import FlowAggregator
from app.detection.signature_engine import SignatureEngine
from app.detection.beaconing_detector import BeaconingDetector
from app.ml.anomaly_detector import get_detector
from app.ml.classifier import get_classifier
from app.config import settings

logger = logging.getLogger(__name__)

_signature_engine = None


def _get_sig_engine():
    global _signature_engine
    if _signature_engine is None:
        _signature_engine = SignatureEngine()
    return _signature_engine


@celery_app.task(bind=True, name="app.tasks.pcap_tasks.analyse_session")
def analyse_session(self, session_id: int):
    """Full analysis pipeline for a capture session."""
    db = SessionLocal()
    try:
        session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
        if not session:
            logger.error(f"Session {session_id} not found")
            return
        if not session.pcap_storage_path or not os.path.exists(session.pcap_storage_path):
            logger.error(f"Session {session_id} PCAP file missing: {session.pcap_storage_path}")
            session.status = "failed"
            db.commit()
            return

        logger.info(f"Starting analysis for session {session_id}: {session.name}")
        session.status = "analysing"
        db.commit()

        # If this was a live capture session, flows were already written to DB
        # in real time. Skip the flow+alert pipeline to avoid duplicates; only
        # run the post-hoc beaconing pass and mark session completed.
        live_flow_count = db.query(func.count(PacketFlow.id)).filter(
            PacketFlow.session_id == session_id
        ).scalar() or 0
        if live_flow_count > 0 and session.session_type == "live":
            logger.info(
                f"Session {session_id} has {live_flow_count} live-written flows — "
                "skipping duplicate flow analysis, running beaconing pass only"
            )
            # Still run beaconing on existing flows
            from app.detection.beaconing_detector import BeaconingDetector
            existing_flows = [
                {
                    "src_ip": pf.src_ip, "dst_ip": pf.dst_ip,
                    "src_port": pf.src_port, "dst_port": pf.dst_port,
                    "protocol": str(pf.protocol.value if pf.protocol else ""),
                    "fwd_bytes": pf.fwd_bytes or 0, "bwd_bytes": pf.bwd_bytes or 0,
                    "fwd_packets": pf.fwd_packets or 0, "bwd_packets": pf.bwd_packets or 0,
                    "duration_ms": pf.duration_ms or 0,
                    "start_time": pf.start_time,
                    "session_id": session_id,
                    "pkt_len_mean": pf.pkt_len_mean or 0,
                    "pkt_len_std": pf.pkt_len_std or 0,
                    "bytes_per_second": pf.bytes_per_second or 0,
                    "packets_per_second": pf.packets_per_second or 0,
                    "iat_mean": pf.iat_mean or 0, "iat_std": pf.iat_std or 0,
                    "syn_count": pf.syn_count or 0, "fin_count": pf.fin_count or 0,
                }
                for pf in db.query(PacketFlow).filter(PacketFlow.session_id == session_id).all()
            ]
            bd = BeaconingDetector()
            for flow in existing_flows:
                bd.add_flow(flow)
            beacon_alerts = bd.detect()
            for alert_data in beacon_alerts:
                from app.models.alert import Alert, AttackCategory, AlertSeverity, DetectionMethod
                alert = Alert(
                    session_id=session_id,
                    title=alert_data.get("title", "Beaconing Detected"),
                    description=alert_data.get("description"),
                    severity=AlertSeverity.high,
                    attack_category=AttackCategory.beaconing,
                    detection_method=DetectionMethod.correlation,
                    src_ip=alert_data.get("src_ip"),
                    dst_ip=alert_data.get("dst_ip"),
                )
                db.add(alert)
            db.commit()
            session.status = "completed"
            session.total_packets = live_flow_count
            db.commit()
            logger.info(f"Session {session_id} live-analysis complete — {len(beacon_alerts)} beaconing alerts added")
            return

        sig_engine = _get_sig_engine()
        detector = get_detector()
        classifier = get_classifier()
        aggregator = FlowAggregator()
        reconstructor = SessionReconstructor(max_streams=5000)
        beacon_detector = BeaconingDetector()

        flow_count = 0
        alert_count = 0
        total_packets = 0
        proto_counts: dict = {}
        BATCH_SIZE = 500
        flow_batch = []
        all_flows: list = []   # kept for post-hoc beaconing analysis

        def _process_flow_batch():
            nonlocal flow_count, alert_count
            if not flow_batch:
                return

            anomaly_results = detector.predict_batch(flow_batch)
            classifier_results = classifier.predict_batch(flow_batch)

            for flow_dict, anomaly, prediction in zip(flow_batch, anomaly_results, classifier_results):
                flow_dict["session_id"] = session_id
                flow_dict["anomaly_score"] = anomaly.get("anomaly_score")
                flow_dict["predicted_attack"] = prediction.get("attack_type")
                flow_dict["ml_confidence"] = prediction.get("confidence")
                flow_dict["ml_features"] = None

                # GeoIP enrichment
                try:
                    from app.geoip import country_code as _cc
                    flow_dict["src_country"] = _cc(flow_dict.get("src_ip", "")) or ""
                    flow_dict["dst_country"] = _cc(flow_dict.get("dst_ip", "")) or ""
                except Exception:
                    pass

                pf = PacketFlow(**{k: v for k, v in flow_dict.items() if hasattr(PacketFlow, k)})
                db.add(pf)
                db.flush()

                # Signature + threat intel + heuristic detectors
                sig_alerts = sig_engine.evaluate(flow_dict)
                for alert_data in sig_alerts:
                    alert = _build_alert(alert_data, pf.id, session_id, DetectionMethod.signature)
                    db.add(alert)
                    alert_count += 1

                # ML anomaly ensemble (IF + LOF + behavioral)
                if anomaly.get("is_anomaly") and anomaly.get("anomaly_score", 0) > 0.65:
                    alert = _build_ml_anomaly_alert(flow_dict, pf.id, session_id, anomaly)
                    db.add(alert)
                    alert_count += 1
                elif prediction.get("is_attack") and prediction.get("confidence", 0) > 0.70:
                    alert = _build_ml_classification_alert(flow_dict, pf.id, session_id, prediction)
                    db.add(alert)
                    alert_count += 1

                all_flows.append(flow_dict)
                flow_count += 1

            db.commit()
            flow_batch.clear()

        # Main packet processing loop
        for pkt in read_pcap_dpkt(session.pcap_storage_path):
            total_packets += 1
            proto = pkt.get("decoded_layer") or pkt.get("protocol", "OTHER")
            proto_counts[proto] = proto_counts.get(proto, 0) + 1

            # Feed session reconstructor
            reconstructor.feed(pkt)

            # Flow aggregation
            completed_flow = aggregator.process_packet(pkt)
            if completed_flow:
                flow_batch.append(completed_flow)
                if len(flow_batch) >= BATCH_SIZE:
                    _process_flow_batch()

            # Periodic DB progress update every 5000 packets
            if total_packets % 5000 == 0:
                session.total_packets = total_packets
                db.commit()

        # Flush remaining flows
        for flow_dict in aggregator.flush_all():
            flow_batch.append(flow_dict)
        _process_flow_batch()

        # Post-hoc beaconing analysis across all session flows
        try:
            beacon_alerts = beacon_detector.analyze_flows(all_flows)
            for ba in beacon_alerts:
                alert_data = ba.to_alert_dict()
                alert = _build_alert(alert_data, None, session_id, DetectionMethod.correlation)
                db.add(alert)
                alert_count += 1
            if beacon_alerts:
                db.commit()
                logger.info(f"Session {session_id}: {len(beacon_alerts)} beaconing alert(s) found")
        except Exception as e:
            logger.warning(f"Beaconing analysis failed: {e}")

        # Compute IO graph (per-second packet/byte buckets from timestamps)
        io_graph = _compute_io_graph(session.pcap_storage_path)

        # Save session reconstruction results + IO graph to JSON cache
        recon_results = reconstructor.get_results(flush=True)
        recon_results["io_graph"] = io_graph
        recon_results["proto_counts"] = proto_counts
        cache_path = os.path.join(
            settings.pcap_storage_path, f"session_{session_id}_recon.json"
        )
        os.makedirs(settings.pcap_storage_path, exist_ok=True)
        with open(cache_path, "w") as f:
            json.dump(recon_results, f, default=str)

        session.status = "completed"
        session.total_packets = total_packets
        session.total_flows = flow_count
        session.ended_at = datetime.now(timezone.utc)
        db.commit()

        logger.info(
            f"Session {session_id} complete: {total_packets} pkts, "
            f"{flow_count} flows, {alert_count} alerts, "
            f"{recon_results['summary']['http_transactions']} HTTP txns, "
            f"{recon_results['summary']['dns_queries']} DNS queries"
        )
        return {
            "session_id": session_id,
            "packets": total_packets,
            "flows": flow_count,
            "alerts": alert_count,
            "http_transactions": recon_results["summary"]["http_transactions"],
            "dns_queries": recon_results["summary"]["dns_queries"],
        }

    except Exception as e:
        logger.exception(f"Analysis failed for session {session_id}: {e}")
        try:
            session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
            if session:
                session.status = "failed"
                db.commit()
        except Exception:
            pass
        raise self.retry(exc=e, countdown=30, max_retries=2)
    finally:
        db.close()


def _compute_io_graph(pcap_path: str) -> list[dict]:
    """Read PCAP timestamps and compute per-second packet/byte buckets."""
    try:
        import dpkt
        buckets: dict[int, dict] = {}
        with open(pcap_path, "rb") as f:
            try:
                reader = dpkt.pcap.Reader(f)
            except Exception:
                reader = dpkt.pcapng.Reader(f)
            for ts, buf in reader:
                sec = int(ts)
                if sec not in buckets:
                    buckets[sec] = {"ts": ts, "pkts": 0, "bytes": 0}
                buckets[sec]["pkts"] += 1
                buckets[sec]["bytes"] += len(buf)
        if not buckets:
            return []
        start_ts = min(buckets)
        return [
            {
                "t": round(v["ts"] - buckets[start_ts]["ts"], 3),
                "pkts": v["pkts"],
                "bytes": v["bytes"],
            }
            for k, v in sorted(buckets.items())
        ]
    except Exception as e:
        logger.warning(f"IO graph computation failed: {e}")
        return []


def _build_alert(alert_data: dict, flow_id, session_id: int, method: DetectionMethod) -> Alert:
    severity_map = {
        "critical": AlertSeverity.critical, "high": AlertSeverity.high,
        "medium": AlertSeverity.medium, "low": AlertSeverity.low,
    }
    category_map = {cat.value: cat for cat in AttackCategory}
    return Alert(
        flow_id=flow_id, session_id=session_id,
        title=f"[{alert_data['rule_id']}] {alert_data['rule_name']}",
        description=alert_data.get("description"),
        attack_category=category_map.get(alert_data.get("attack_category"), AttackCategory.unknown),
        severity=severity_map.get(alert_data.get("severity"), AlertSeverity.medium),
        detection_method=method,
        rule_id=alert_data.get("rule_id"),
        rule_name=alert_data.get("rule_name"),
        confidence=1.0,
        mitre_technique=alert_data.get("mitre_technique"),
        mitre_tactic=alert_data.get("mitre_tactic"),
        src_ip=alert_data.get("src_ip"),
        dst_ip=alert_data.get("dst_ip"),
        src_port=alert_data.get("src_port"),
        dst_port=alert_data.get("dst_port"),
        protocol=str(alert_data.get("protocol") or ""),
        raw_evidence=alert_data.get("raw_evidence"),
        ioc_list=alert_data.get("ioc_fields"),
        investigator_summary=alert_data.get("investigator_summary"),
        recommended_action=alert_data.get("recommended_action"),
        detected_at=datetime.now(timezone.utc),
    )


def _build_ml_anomaly_alert(flow: dict, flow_id: int, session_id: int, anomaly: dict) -> Alert:
    score = anomaly.get("anomaly_score", 0.0)
    reason = anomaly.get("anomaly_reason", "Ensemble anomaly detection")
    if_s = anomaly.get("if_score", 0.0)
    lof_s = anomaly.get("lof_score", 0.0)
    bscore = anomaly.get("behavioral_score", 0.0)
    return Alert(
        flow_id=flow_id, session_id=session_id,
        title=f"AI Anomaly Detected — Ensemble Score {score:.3f}",
        description=(
            "AI ensemble (Isolation Forest + LOF + Behavioral Profiling) detected a flow "
            "that deviates significantly from normal baseline traffic patterns."
        ),
        attack_category=AttackCategory.anomaly,
        severity=AlertSeverity.critical if score > 0.90 else AlertSeverity.high if score > 0.75 else AlertSeverity.medium,
        detection_method=DetectionMethod.ml_anomaly,
        anomaly_score=score,
        ml_model="IF+LOF+Behavioral",
        src_ip=flow.get("src_ip"), dst_ip=flow.get("dst_ip"),
        src_port=flow.get("src_port"), dst_port=flow.get("dst_port"),
        protocol=str(flow.get("protocol") or ""),
        raw_evidence={
            "if_score": if_s, "lof_score": lof_s, "behavioral_score": bscore,
            "ensemble_score": score, "reason": reason,
        },
        investigator_summary=(
            f"Ensemble score {score:.3f} (IF:{if_s:.3f} + LOF:{lof_s:.3f} + Behavioral:{bscore:.3f}). "
            f"Reason: {reason}"
        ),
        recommended_action=(
            f"Investigate {flow.get('src_ip')} → {flow.get('dst_ip')}:{flow.get('dst_port')}. "
            "Correlate with other alerts from the same source IP."
        ),
        detected_at=datetime.now(timezone.utc),
    )


def _build_ml_classification_alert(flow: dict, flow_id: int, session_id: int, prediction: dict) -> Alert:
    category_map = {cat.value: cat for cat in AttackCategory}
    attack_type = prediction.get("attack_type", "unknown")
    confidence = prediction.get("confidence", 0)
    severity_map = {
        "ddos": AlertSeverity.critical, "lateral_movement": AlertSeverity.critical,
        "data_exfiltration": AlertSeverity.critical, "malware_callback": AlertSeverity.critical,
        "dns_tunneling": AlertSeverity.high, "beaconing": AlertSeverity.high,
        "brute_force": AlertSeverity.high, "port_scan": AlertSeverity.medium,
        "insider_threat": AlertSeverity.high, "icmp_covert_channel": AlertSeverity.high,
    }
    return Alert(
        flow_id=flow_id, session_id=session_id,
        title=f"ML Classifier: {attack_type.replace('_', ' ').title()} ({confidence*100:.0f}% confidence)",
        attack_category=category_map.get(attack_type, AttackCategory.unknown),
        severity=severity_map.get(attack_type, AlertSeverity.medium),
        detection_method=DetectionMethod.ml_supervised,
        confidence=confidence,
        ml_model="RandomForest",
        src_ip=flow.get("src_ip"), dst_ip=flow.get("dst_ip"),
        src_port=flow.get("src_port"), dst_port=flow.get("dst_port"),
        protocol=str(flow.get("protocol") or ""),
        investigator_summary=(
            f"The ML classifier identified this flow as '{attack_type}' with {confidence*100:.0f}% confidence. "
            "Based on patterns from the CIC-IDS2017 dataset."
        ),
        recommended_action=f"Investigate the source IP {flow.get('src_ip')} for {attack_type} activity.",
        detected_at=datetime.now(timezone.utc),
    )
