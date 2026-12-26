"""Rule phát hiện secret (khóa, token) bị lộ trong file."""
import re

from dlp.rules import Rule

def _not_placeholder(value: str) -> bool:
    """Loại giá trị mẫu (changeme...) và chuỗi không trộn chữ với số."""
    low = value.lower()
    if any (w in low for w in ("example", "changeme", "your_", "your-", "xxxx", "placeholder")):
        return False
    return any(c.isdigit() for c in value ) and any(c.isalpha() for c in value)

SECRET_RULES: list[Rule] = [
    Rule(id="aws_access_key", severity=90, description="AWS access key ID", base_score=0.85,
         pattern=re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    Rule(id="github_token", severity=90, description="GitHub token", base_score=0.90,
         pattern=re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})(?![A-Za-z0-9_])")),
    Rule(id="private_key", severity=95, description="Private key header", base_score=0.95,
         pattern=re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")),
    Rule(id="jwt", severity=70, description="JSON Web Token", base_score=0.75,
         pattern=re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    # Nhóm "secret": chỉ lấy phần giá trị, không lấy tên biến.
    Rule(id="generic_secret", severity=60, description="Hard-coded password or API key", base_score=0.50,
         validator=_not_placeholder, validator_boost=0.0,
         pattern=re.compile(r"""(?i)(?:password|passwd|secret|api[_-]?key|token)(?:[_-]?(?:access[_-]?)?key)?["']?\s*[:=]\s*["']?(?P<secret>[A-Za-z0-9_\-.!@#%^&*+/=]{8,})""")),
]
