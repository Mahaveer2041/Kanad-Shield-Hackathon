"""
Live packet capture using Scapy. Requires CAP_NET_RAW or root.
Runs as a background thread; pushes packets into a queue for the processing pipeline.
"""
import threading
import queue
import logging
from datetime import datetime, timezone
from typing import Optional, Callable
from scapy.all import AsyncSniffer, Packet
from scapy.utils import PcapWriter
from app.config import settings

logger = logging.getLogger(__name__)


class LiveCaptureAgent:
    def __init__(
        self,
        session_id: int,
        interface: str = None,
        bpf_filter: str = None,
        packet_callback: Optional[Callable] = None,
        pcap_output_path: Optional[str] = None,
    ):
        self.session_id = session_id
        self.interface = interface or settings.default_capture_interface
        self.bpf_filter = bpf_filter
        self.packet_callback = packet_callback
        self.pcap_output_path = pcap_output_path

        self.packet_queue: queue.Queue = queue.Queue(maxsize=50000)
        self._sniffer: Optional[AsyncSniffer] = None
        self._running = False
        self._packet_count = 0
        self._byte_count = 0
        self._lock = threading.Lock()
        # Stream-write to PCAP instead of accumulating packets in RAM
        self._pcap_writer: Optional[PcapWriter] = None
        if pcap_output_path:
            try:
                import os
                os.makedirs(os.path.dirname(pcap_output_path), exist_ok=True)
                self._pcap_writer = PcapWriter(pcap_output_path, append=False, sync=False)
            except Exception as e:
                logger.warning(f"[Session {session_id}] Could not open PcapWriter: {e}")

    def start(self):
        if self._running:
            return
        self._running = True
        logger.info(f"[Session {self.session_id}] Starting capture on {self.interface} filter='{self.bpf_filter}'")
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=self._on_packet,
            store=False,
        )
        self._sniffer.start()

    def stop(self) -> dict:
        if not self._running:
            return {}
        self._running = False
        if self._sniffer:
            try:
                self._sniffer.stop()
            except Exception as e:
                logger.warning(f"[Session {self.session_id}] Sniffer stop error (may not have started): {e}")

        if self._pcap_writer:
            try:
                self._pcap_writer.flush()
                self._pcap_writer.close()
                logger.info(f"[Session {self.session_id}] PCAP stream closed at {self.pcap_output_path}")
            except Exception as e:
                logger.warning(f"[Session {self.session_id}] PcapWriter close error: {e}")
            self._pcap_writer = None

        return {
            "packet_count": self._packet_count,
            "byte_count": self._byte_count,
        }

    def _on_packet(self, pkt: Packet):
        with self._lock:
            self._packet_count += 1
            self._byte_count += len(pkt)
            if self._pcap_writer:
                try:
                    self._pcap_writer.write(pkt)
                except Exception:
                    pass

        # Non-blocking put; drop if queue is full to avoid memory exhaustion
        try:
            self.packet_queue.put_nowait(pkt)
        except queue.Full:
            pass

        if self.packet_callback:
            try:
                self.packet_callback(pkt, self.session_id)
            except Exception as e:
                logger.warning(f"Packet callback error: {e}")

    def is_running(self) -> bool:
        return self._running

    @property
    def stats(self) -> dict:
        return {
            "session_id": self.session_id,
            "running": self._running,
            "packet_count": self._packet_count,
            "byte_count": self._byte_count,
            "queue_size": self.packet_queue.qsize(),
        }


# Global registry of active capture sessions
_active_captures: dict[int, LiveCaptureAgent] = {}
_registry_lock = threading.Lock()


def start_capture(session_id: int, interface: str, bpf_filter: str = None,
                  pcap_path: str = None, callback: Callable = None) -> LiveCaptureAgent:
    with _registry_lock:
        agent = LiveCaptureAgent(
            session_id=session_id,
            interface=interface,
            bpf_filter=bpf_filter,
            pcap_output_path=pcap_path,
            packet_callback=callback,
        )
        agent.start()
        _active_captures[session_id] = agent
        return agent


def stop_capture(session_id: int) -> dict:
    with _registry_lock:
        agent = _active_captures.pop(session_id, None)
    if agent:
        return agent.stop()
    return {}


def get_capture_stats(session_id: int) -> Optional[dict]:
    agent = _active_captures.get(session_id)
    return agent.stats if agent else None


def list_active_sessions() -> list[int]:
    return list(_active_captures.keys())
