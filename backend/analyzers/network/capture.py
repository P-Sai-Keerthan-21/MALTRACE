"""Read a PCAP or PCAPNG file one packet at a time and decode it down to IP.

The file is untrusted: record sizes are bounded before anything is read, and a
packet that cannot be decoded is reported as such instead of raising.
"""
from typing import BinaryIO, Iterator, Optional, Tuple

import dpkt

MAX_RECORD_BYTES = 16 * 1024 * 1024
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
LINK_TYPES = {
    1: "ethernet", 113: "linux_sll", 276: "linux_sll2",
    12: "raw_ip", 14: "raw_ip", 101: "raw_ip", 228: "raw_ip", 229: "raw_ip",
}
_LINK_PARSERS = {"ethernet": dpkt.ethernet.Ethernet, "linux_sll": dpkt.sll.SLL, "linux_sll2": dpkt.sll2.SLL2}
NOT_IP, MALFORMED = "non_ip", "malformed"


class CaptureError(Exception):
    """The file cannot be analysed. The message is shown to users."""


class _BoundedFile:
    """Refuses absurd read sizes and remembers whether the file ended mid-record."""

    def __init__(self, fh: BinaryIO) -> None:
        self._fh = fh
        self.cut_short = False

    def read(self, size: int = -1) -> bytes:
        if not 0 <= size <= MAX_RECORD_BYTES:
            raise ValueError("record size out of range")
        data = self._fh.read(size)
        if 0 < len(data) < size:
            self.cut_short = True
        return data


class Capture:
    def __init__(self, fh: BinaryIO) -> None:
        self.format = "pcapng" if fh.read(4) == _PCAPNG_MAGIC else "pcap"
        fh.seek(0)
        self._file = _BoundedFile(fh)
        try:
            self._reader = (dpkt.pcapng.Reader if self.format == "pcapng" else dpkt.pcap.Reader)(self._file)
        except Exception:
            raise CaptureError("This is not a readable PCAP or PCAPNG file.") from None
        link_type = self._reader.datalink()
        if link_type not in LINK_TYPES:
            raise CaptureError(f"Captures with link type {link_type} are not supported.")
        self.link_type = LINK_TYPES[link_type]
        self.damaged = False

    def packets(self) -> Iterator[Tuple[float, bytes]]:
        """Yield (timestamp, frame). Stops, and sets ``damaged``, where the file stops making sense."""
        try:
            for timestamp, frame in self._reader:
                yield float(timestamp), frame
        except Exception:
            self.damaged = True
        self.damaged = self.damaged or self._file.cut_short


def decode(link_type: str, frame: bytes) -> Tuple[Optional[object], str]:
    """(IP or IPv6 packet, "") or (None, why not)."""
    try:
        if link_type == "raw_ip":
            parser = {4: dpkt.ip.IP, 6: dpkt.ip6.IP6}.get(frame[0] >> 4)
            return (parser(frame), "") if parser else (None, MALFORMED)
        data = _LINK_PARSERS[link_type](frame).data
    except Exception:
        return None, MALFORMED
    if isinstance(data, (dpkt.ip.IP, dpkt.ip6.IP6)):
        return data, ""
    return None, NOT_IP
