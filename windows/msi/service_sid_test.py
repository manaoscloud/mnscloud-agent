import hashlib
import re
from pathlib import Path


def service_sid(name: str) -> str:
    digest = hashlib.sha1(name.upper().encode("utf-16le"), usedforsecurity=False).digest()  # NOSONAR: Windows service SID derivation, not a security hash
    words = [str(int.from_bytes(digest[i:i + 4], "little")) for i in range(0, 20, 4)]
    return "S-1-5-80-" + "-".join(words)


text = Path(__file__).with_name("Package.wxs").read_text()
value = re.search(r"ServiceSid = (S-1-5-80-[0-9-]+)", text).group(1)
assert value == service_sid("MNSCloudAgent")
