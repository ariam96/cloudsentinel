import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ConfidenceBadge, formatResourceType, GradeBadge, SeverityBadge } from "../../src/components/Badges";

describe("Badges", () => {
  it("renders severity, confidence, grade, and formatted AWS types", () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <ConfidenceBadge confidence="potential" />
        <GradeBadge grade="A" />
      </div>
    );
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("potential")).toBeInTheDocument();
    expect(screen.getByText("A")).toBeInTheDocument();
    expect(formatResourceType("ec2_instance")).toBe("EC2 Instance");
    expect(formatResourceType("rds_instance")).toBe("RDS Database");
  });
});
