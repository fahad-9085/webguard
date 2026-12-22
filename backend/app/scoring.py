"""WebGuard's educational scoring rubric.

The score starts at 100 and deducts a fixed, published number of points
for each problem finding. This replaced an earlier credit-ratio model
(passed = full credit, warning = quarter credit, category weight
multiplied by the fraction passed) after real-world testing showed it
over-penalised ordinary sites: with only five scored headers, each
missing header silently cost about a fifth of the 35-point header
weight, so a typical HTTPS site landed near 55-60 (B-) where other
tools report roughly 75-80. A deduction table is also easier to explain
and defend in a viva: every point lost names the finding that lost it.

Rubric (points deducted; category caps in WEIGHTS):

    Transport (cap 30)   plain HTTP 25 · certificate invalid/expired 20
                         negotiated legacy TLS session 15 ·
                         certificate expiring soon 4
                         no HTTP-to-HTTPS upgrade 5
    Headers (cap 30)     missing CSP 10 · missing HSTS 8 · missing
                         frame protection 6 · missing nosniff 4 ·
                         missing Referrer-Policy 4. A present but weak
                         header deducts about half of missing it (the
                         header check sets Finding.deduction).
    Cookies (cap 15)     SameSite=None without Secure 12 · cookies
                         without Secure 8 · invalid SameSite 4 ·
                         invalid lifetime 3. Grouped by attribute, so
                         many cookies cannot stack deductions.
    Content (cap 25)     password form without HTTPS 15 · exposed
                         sensitive file 15 · active mixed content 12 ·
                         malware indicators 8 · passive mixed content
                         5 · debug/error disclosure 5 · ambiguous
                         exposure or GET password form 6.

Informational and not-applicable findings deduct nothing. Optional
policies (Permissions/COOP/CORP/COEP), reputation and optional modules
never enter the score. A category with no evaluated checks (for
example no cookies were observed) deducts nothing and is labelled with
the reason instead of "Excluded": it is neither a pass nor a penalty.
Unavailable checks reduce coverage; below the coverage gates the score
is withheld, and below 75% coverage it is provisional.

Calibration targets (synthetic patterns in tests/test_scoring.py):
well-configured HTTPS with one or two header issues scores about
82-92; HTTPS with no security headers but otherwise clean scores 70;
plain HTTP with form/exposure/cookie problems scores below 50; a
perfect pattern scores 100.
"""
from decimal import Decimal, ROUND_HALF_UP

from pydantic import BaseModel

from .checks.headers import COEP, COOP, CORP, CSP, FRAME, HSTS, PERM, REF, TYPE
from .checks.models import Finding

# Category caps: the most points one category can deduct.
WEIGHTS = {"transport": 30, "headers": 30, "cookies": 15, "content": 25}
RATINGS = [(90, "Excellent configuration"), (75, "Good configuration"),
           (60, "Needs improvement"), (40, "Weak configuration"),
           (0, "Significant configuration concerns")]
INSUFFICIENT = "Insufficient information to calculate a reliable score."

# Missing-header deductions, by importance. A present but weak header
# carries a smaller Finding.deduction set by the header check itself.
HEADER_DEDUCTIONS = {CSP: 10, HSTS: 8, FRAME: 6, TYPE: 4, REF: 4}

# (category, finding name, status) -> points deducted.
DEDUCTIONS = {
    ("transport", "Final transport", "attention"): 25,
    ("transport", "Certificate validity", "attention"): 20,
    ("transport", "Certificate validity", "warning"): 4,
    ("transport", "TLS version", "attention"): 15,
    ("transport", "HTTP upgrade", "warning"): 5,
    ("cookies", "Cookie SameSite attribute", "attention"): 12,
    ("cookies", "Cookie Secure attribute", "warning"): 8,
    ("cookies", "Cookie SameSite attribute", "warning"): 4,
    ("cookies", "Cookie lifetime", "warning"): 3,
    ("content", "Form security", "attention"): 15,
    ("content", "Public file exposure", "attention"): 15,
    ("content", "Mixed content", "attention"): 12,
    ("content", "Malware indicators", "warning"): 8,
    ("content", "Form security", "warning"): 6,
    ("content", "Public file exposure", "warning"): 6,
    ("content", "Mixed content", "warning"): 5,
    ("content", "Information disclosure", "warning"): 5,
}
GENERIC = {"attention": 12, "warning": 4}
OPTIONAL_HEADERS = {COEP, COOP, CORP, PERM}


class Breakdown(BaseModel):
    category: str
    weight: int
    passed: int
    evaluated: int
    unavailable: int
    earned: float | None
    deducted: float = 0
    # Plain-English reason when the category could not be scored, for
    # example "No cookies observed". None when it was scored.
    note: str | None = None


class Score(BaseModel):
    grade: str | None = None
    value: int | None
    rating: str
    coverage_percent: int
    evaluated: int
    applicable: int
    active_weight: int
    deducted: float = 0
    breakdown: list[Breakdown]
    notice: str = "WebGuard educational rating only. This is not a security certification."


def rounded(value):
    return int(Decimal(value).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


# Letter thresholds inspired by ImmuniWeb. WebGuard retains its own rubric.
def grade(value):
    bands = [(90, "A"), (80, "A-"), (70, "B+"), (60, "B"), (50, "B-"),
             (35, "C+"), (20, "C"), (0, "F")]
    return next(letter for minimum, letter in bands if value >= minimum)


def rating(value):
    return next(label for minimum, label in RATINGS if value >= minimum)


def category_of(item):
    return "transport" if item.category in {"https", "tls"} else item.category


def is_scored(item):
    """True when a finding belongs in the score calculation at all."""
    if category_of(item) not in WEIGHTS:
        return False
    if item.category == "headers" and item.name in OPTIONAL_HEADERS:
        return False
    return True


def deduction(item):
    """Points one finding deducts. Passed/informational deduct nothing."""
    if item.status not in GENERIC:
        return 0.0
    if item.deduction is not None:
        return float(item.deduction)
    category = category_of(item)
    if category == "headers" and item.name in HEADER_DEDUCTIONS:
        return float(HEADER_DEDUCTIONS[item.name])
    return float(DEDUCTIONS.get((category, item.name, item.status),
                                 GENERIC[item.status]))


def _note(category, items, evaluated, unavailable):
    """Why a category has no score, in plain English."""
    if evaluated:
        return None
    if category == "cookies" and any(
            item.name == "Public cookies"
            and item.evidence.startswith("No Set-Cookie") for item in items):
        return "No cookies observed"
    if unavailable:
        return "Unavailable"
    if items:
        return "Not applicable"
    return "Not checked"


def calculate(findings: list[Finding]) -> Score:
    buckets = {name: [] for name in WEIGHTS}
    for item in findings:
        if is_scored(item):
            buckets[category_of(item)].append(item)

    active_weight = evaluated = applicable = 0
    total_deducted = 0.0
    breakdown = []
    for category, items in buckets.items():
        weight = WEIGHTS[category]
        scored = [item for item in items
                  if item.status not in {"information", "not_applicable"}]
        unknown = sum(item.status == "unavailable" for item in scored)
        completed = len(scored) - unknown
        passed = sum(item.status == "passed" for item in scored)
        applicable += len(scored)
        evaluated += completed
        # Category cap: repeated minor issues cannot stack past the cap.
        deducted = min(float(weight), sum(deduction(item) for item in scored))
        earned = None
        if completed:
            active_weight += weight
            total_deducted += deducted
            earned = round(weight - deducted, 2)
        else:
            deducted = 0.0
        breakdown.append(Breakdown(
            category=category, weight=weight, passed=passed,
            evaluated=completed, unavailable=unknown, earned=earned,
            deducted=round(deducted, 2),
            note=_note(category, items, completed, unknown)))

    coverage = rounded(100 * evaluated / applicable) if applicable else 0
    # At least four checks, half the applicable checks and at least half
    # the total category weight actually evaluated.
    enough = evaluated >= 4 and active_weight >= 50 and 2 * evaluated >= applicable
    value = max(0, rounded(100 - total_deducted)) if enough else None
    label = rating(value) if enough else INSUFFICIENT
    # Use exact counts so rounding cannot promote a partial assessment.
    if enough and evaluated * 4 < applicable * 3:
        label = "Provisional score"
    return Score(value=value, grade=grade(value) if enough else None, rating=label,
                 coverage_percent=coverage, evaluated=evaluated, applicable=applicable,
                 active_weight=active_weight, deducted=round(total_deducted, 2),
                 breakdown=breakdown)


def header_score(findings: list[Finding]):
    """Standalone header-tool score: 0-100 for headers alone.

    Uses the same deductions and grade bands as the full score, scaled
    by the header cap so missing every scored header is 0 (F), while
    missing only nosniff is about 87 (A-). Returns
    (score or None, passed, evaluated, unavailable).
    """
    scored = [item for item in findings if is_scored(item)
              and item.status not in {"information", "not_applicable"}]
    unavailable = sum(item.status == "unavailable" for item in scored)
    completed = [item for item in scored if item.status != "unavailable"]
    passed = sum(item.status == "passed" for item in completed)
    if len(completed) < 3 or unavailable:
        return None, passed, len(completed), unavailable
    deducted = min(float(WEIGHTS["headers"]),
                   sum(deduction(item) for item in completed))
    value = max(0, rounded(100 - 100 * deducted / WEIGHTS["headers"]))
    return value, passed, len(completed), unavailable
