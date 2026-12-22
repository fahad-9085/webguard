"""Apply selected modules to the Phase 4 observation without fetching a site."""
from pydantic import BaseModel, Field, computed_field

from ..checks.models import Review
from ..checks.review import review
from ..outbound import Page
from ..policy import Rejected
from ..schemas import AssessmentRequest
from ..scoring import Score, calculate
from ..remediation.rules import Recommendation, recommend
from .dependencies import OsvClient
from .page import Performance, Privacy, Technology, document, performance, privacy, resources, technologies
from .reputation import Reputation, SafeBrowsing


class OptionalReport(BaseModel):
    technology_overview: Technology | None = None
    privacy_review: Privacy | None = None
    performance_summary: Performance | None = None
    reputation_check: Reputation = Reputation(state="Check skipped", detail="Not selected.")
    unavailable: dict[str, str] = Field(default_factory=dict)


class Assessment(BaseModel):
    core: Review
    optional: OptionalReport
    score: Score
    recommendations: list[Recommendation]

    @computed_field
    @property
    def reputation_warning(self) -> Reputation | None:
        result = self.optional.reputation_check
        return result if result.state == "Potential threat reported" else None


class _OfflineSettings:
    osv_enabled = False
    osv_timeout_seconds = 8.0
    osv_max_lookups = 0


class AssessmentService:
    def __init__(self, provider: SafeBrowsing, settings=None, osv_transport=None):
        self.provider = provider
        # Without explicit settings (tests, examples) OSV stays offline:
        # bundled Retire.js matching still runs, no network is touched.
        self.osv = OsvClient(settings, transport=osv_transport) if settings \
            else OsvClient(_OfflineSettings())

    async def assess(self, request: AssessmentRequest, observation: Page | Rejected) -> Assessment:
        result = self.prepare(request, observation)
        if request.options.reputation_check and isinstance(observation, Page):
            result.optional.reputation_check = await self.provider.lookup(request.url)
        return result

    def prepare(self, request: AssessmentRequest, observation: Page | Rejected) -> Assessment:
        core = review(request.url, observation)
        result = Assessment(core=core, optional=OptionalReport(),
                            score=calculate(core.findings), recommendations=recommend(core.findings))
        optional = result.optional
        options = request.options
        selected = [name for name in ("technology_overview", "privacy_review", "performance_summary")
                    if getattr(options, name)]
        if isinstance(observation, Rejected):
            for name in selected:
                optional.unavailable[name] = "No usable response."
            if options.reputation_check:
                optional.reputation_check = Reputation(state="Check skipped", detail="No permitted page.")
            return result

        if selected:
            self._page_modules(observation, selected, optional)
        return result

    def _page_modules(self, page, selected, optional):
        try:
            soup = document(page)
        except (ValueError, AssertionError, RecursionError):
            for name in selected:
                optional.unavailable[name] = "Complete supported HTML unavailable."
            return
        refs = None
        for name in selected:
            try:
                if name == "technology_overview":
                    optional.technology_overview = technologies(page, soup, self.osv)
                else:
                    if refs is None:
                        refs = list(resources(soup))
                    if name == "privacy_review":
                        optional.privacy_review = privacy(page, soup, refs)
                    else:
                        optional.performance_summary = performance(page, refs)
            except (ValueError, TypeError, RecursionError):
                optional.unavailable[name] = "Unable to interpret the page for this option."
