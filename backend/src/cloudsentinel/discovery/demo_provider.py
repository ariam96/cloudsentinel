import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from cloudsentinel.domain import DiscoverySnapshot

FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures"

AVAILABLE_SCENARIOS: frozenset[str] = frozenset(
    {
        "vulnerable_enterprise",
        "secure_baseline",
    }
)


def list_available_demo_scenarios() -> list[str]:
    return sorted(AVAILABLE_SCENARIOS)


class UnknownDemoScenarioError(ValueError):
    pass


class DemoResourceProvider:
    mode: Literal["demo", "aws"] = "demo"

    def __init__(self, scenario: str = "vulnerable_enterprise") -> None:
        if scenario not in AVAILABLE_SCENARIOS:
            allowed = ", ".join(sorted(AVAILABLE_SCENARIOS))
            raise UnknownDemoScenarioError(
                f"Unknown demo scenario '{scenario}'. Allowed scenarios: {allowed}."
            )
        self._scenario = scenario

    @property
    def scenario(self) -> str:
        return self._scenario

    def discover(self, regions: list[str]) -> DiscoverySnapshot:
        snapshot_path = FIXTURES_ROOT / self._scenario / "snapshot.json"
        raw = json.loads(snapshot_path.read_text(encoding="utf-8"))
        snapshot = DiscoverySnapshot.model_validate(raw)

        now = datetime.now(UTC)
        requested_regions = {r.strip() for r in regions if r.strip()}

        if requested_regions:
            filtered_resources = [
                r.model_copy(update={"discovered_at": now})
                for r in snapshot.resources
                if r.region == "global" or r.region in requested_regions
            ]
            kept_uids = {r.resource_uid for r in filtered_resources}
            filtered_relationships = [
                rel
                for rel in snapshot.relationships
                if rel.source_uid in kept_uids and rel.target_uid in kept_uids
            ]
            effective_regions = sorted(requested_regions)
        else:
            filtered_resources = [
                r.model_copy(update={"discovered_at": now}) for r in snapshot.resources
            ]
            filtered_relationships = list(snapshot.relationships)
            effective_regions = list(snapshot.regions)

        return snapshot.model_copy(
            update={
                "regions": effective_regions,
                "collected_at": now,
                "resources": filtered_resources,
                "relationships": filtered_relationships,
            }
        )
