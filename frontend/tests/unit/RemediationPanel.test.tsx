import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { RemediationPanel } from "../../src/components/RemediationPanel";
import type { RemediationAdvice } from "../../src/types/api";

const SAMPLE_ADVICE: RemediationAdvice = {
  problem_summary: "S3 bucket allows public access",
  recommended_action: "Enable all four Block Public Access settings on the bucket.",
  aws_cli_command: "aws s3api put-public-access-block --bucket prod-public-reports-bucket",
  terraform_snippet: 'resource "aws_s3_bucket_public_access_block" "reports" {\n  block_public_acls = true\n}',
  expected_security_improvement: "Prevents unauthenticated reads.",
  operational_impact: "Public static traffic will receive 403.",
  advisory_only: true,
};

describe("RemediationPanel", () => {
  it("renders advisory banner, switches between AWS CLI and Terraform tabs, and displays impact", async () => {
    const user = userEvent.setup();
    render(<RemediationPanel remediation={SAMPLE_ADVICE} />);

    expect(screen.getByText(/Advisory Only/i)).toBeInTheDocument();
    expect(screen.getByText(/put-public-access-block/)).toBeInTheDocument();
    expect(screen.getByText(/Prevents unauthenticated reads/)).toBeInTheDocument();
    expect(screen.getByText(/Public static traffic will receive 403/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Terraform HCL" }));
    expect(screen.getByText(/aws_s3_bucket_public_access_block/)).toBeInTheDocument();
  });

  it("handles empty remediation payloads gracefully", () => {
    render(<RemediationPanel remediation={{}} />);
    expect(screen.getByText(/No remediation template/i)).toBeInTheDocument();
  });
});
