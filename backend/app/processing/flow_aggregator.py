"""
Aggregates individual packets into bidirectional 5-tuple flows.
A flow = unique (src_ip, dst_ip, src_port, dst_port, protocol).
Flows are flushed when idle > timeout or FIN/RST is seen.
"""
import time
import math
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

FlowKey = Tuple[str, str, Optional[int], Optional[int], str]


class FlowRecord:
    def __init__(self, key: FlowKey, first_pkt: dict):
        self.key = key
        self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol = key

        self.start_time = first_pkt["timestamp"]
        self.last_time = first_pkt["timestamp"]

        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0

        self._fwd_pkt_sizes: List[int] = []
        self._bwd_pkt_sizes: List[int] = []
        self._all_pkt_sizes: List[int] = []
        self._fwd_iats: List[float] = []
        self._bwd_iats: List[float] = []
        self._last_fwd_time: Optional[float] = None
        self._last_bwd_time: Optional[float] = None

        self.syn_count = 0
        self.ack_count = 0
        self.fin_count = 0
        self.rst_count = 0
        self.psh_count = 0

        self.app_protocol: Optional[str] = None
        self.app_data: Optional[dict] = None

        self.is_finished = False
        self._add_packet(first_pkt, forward=True)

    def add_packet(self, pkt: dict):
        is_forward = (pkt.get("src_ip") == self.src_ip)
        self.last_time = pkt["timestamp"]
        self._add_packet(pkt, forward=is_forward)

        flags = pkt.get("flags", "") or ""
        if "FIN" in flags or "RST" in flags:
            self.is_finished = True

    def _add_packet(self, pkt: dict, forward: bool):
        size = pkt.get("length", 0)
        ts = pkt["timestamp"]
        self._all_pkt_sizes.append(size)

        flags = pkt.get("flags", "") or ""
        if "SYN" in flags: self.syn_count += 1
        if "ACK" in flags: self.ack_count += 1
        if "FIN" in flags: self.fin_count += 1
        if "RST" in flags: self.rst_count += 1
        if "PSH" in flags: self.psh_count += 1

        if not self.app_protocol and pkt.get("decoded_layer"):
            self.app_protocol = pkt["decoded_layer"]
            self.app_data = pkt.get("decoded_fields")

        if forward:
            self.fwd_packets += 1
            self.fwd_bytes += size
            self._fwd_pkt_sizes.append(size)
            if self._last_fwd_time is not None:
                self._fwd_iats.append((ts - self._last_fwd_time) * 1e6)
            self._last_fwd_time = ts
        else:
            self.bwd_packets += 1
            self.bwd_bytes += size
            self._bwd_pkt_sizes.append(size)
            if self._last_bwd_time is not None:
                self._bwd_iats.append((ts - self._last_bwd_time) * 1e6)
            self._last_bwd_time = ts

    def to_dict(self) -> dict:
        duration_s = max(self.last_time - self.start_time, 1e-6)
        total_bytes = self.fwd_bytes + self.bwd_bytes
        total_pkts = self.fwd_packets + self.bwd_packets
        all_iats = self._fwd_iats + self._bwd_iats

        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": datetime.fromtimestamp(self.start_time, tz=timezone.utc),
            "end_time": datetime.fromtimestamp(self.last_time, tz=timezone.utc),
            "duration_ms": duration_s * 1000,
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_bytes": self.bwd_bytes,
            "pkt_len_mean": _mean(self._all_pkt_sizes),
            "pkt_len_std": _std(self._all_pkt_sizes),
            "pkt_len_min": min(self._all_pkt_sizes) if self._all_pkt_sizes else 0,
            "pkt_len_max": max(self._all_pkt_sizes) if self._all_pkt_sizes else 0,
            "iat_mean": _mean(all_iats),
            "iat_std": _std(all_iats),
            "iat_min": min(all_iats) if all_iats else 0.0,
            "iat_max": max(all_iats) if all_iats else 0.0,
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "fin_count": self.fin_count,
            "rst_count": self.rst_count,
            "psh_count": self.psh_count,
            "bytes_per_second": total_bytes / duration_s,
            "packets_per_second": total_pkts / duration_s,
            "app_protocol": self.app_protocol,
            "app_data": self.app_data,
        }


class FlowAggregator:
    def __init__(self, flow_timeout_s: float = 120.0):
        self._flows: Dict[FlowKey, FlowRecord] = {}
        self.flow_timeout_s = flow_timeout_s
        self._completed: List[dict] = []

    def process_packet(self, pkt: dict) -> Optional[dict]:
        """Feed a packet in; returns a completed flow dict if one was just closed."""
        key = self._make_key(pkt)
        if key is None:
            return None

        now = pkt["timestamp"]
        self._expire_idle_flows(now)

        if key in self._flows:
            flow = self._flows[key]
            flow.add_packet(pkt)
            if flow.is_finished:
                completed = self._flows.pop(key).to_dict()
                self._completed.append(completed)
                return completed
        else:
            # Check reverse direction key
            rev_key = (key[1], key[0], key[3], key[2], key[4])
            if rev_key in self._flows:
                self._flows[rev_key].add_packet(pkt)
            else:
                self._flows[key] = FlowRecord(key, pkt)

        return None

    def flush_all(self) -> List[dict]:
        """Force-flush all open flows (call at end of PCAP)."""
        result = [f.to_dict() for f in self._flows.values()]
        result.extend(self._completed)
        self._flows.clear()
        self._completed.clear()
        return result

    def _expire_idle_flows(self, now: float):
        expired = [k for k, f in self._flows.items() if (now - f.last_time) > self.flow_timeout_s]
        for k in expired:
            self._completed.append(self._flows.pop(k).to_dict())

    @staticmethod
    def _make_key(pkt: dict) -> Optional[FlowKey]:
        src = pkt.get("src_ip")
        dst = pkt.get("dst_ip")
        proto = pkt.get("protocol", "OTHER")
        if not src or not dst:
            return None
        return (src, dst, pkt.get("src_port"), pkt.get("dst_port"), proto)


def _mean(vals: list) -> Optional[float]:
    return sum(vals) / len(vals) if vals else None


def _std(vals: list) -> Optional[float]:
    if len(vals) < 2:
        return None
    m = _mean(vals)
    return math.sqrt(sum((x - m) ** 2 for x in vals) / len(vals))
