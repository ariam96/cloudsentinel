import { describe, expect, it } from "vitest";
import type { ScanGraphResponse } from "../../src/types/api";
import { layoutScanGraph } from "../../src/utils/graphLayout";

describe("layoutScanGraph", () => {
  it("computes deterministic left-to-right dagre positions and highlights selected path edges", () => {
    const graph: ScanGraphResponse = {
      scan_id: "scan-1",
      mode: "attack_paths",
      highlighted_path_id: "path-1",
      attack_path_count: 1,
      nodes: [
        {
          id: "internet:0.0.0.0/0",
          resource_id: null,
          resource_uid: "internet:0.0.0.0/0",
          label: "Public Internet (0.0.0.0/0)",
          resource_type: "internet",
          region: "external",
          is_public: true,
          sensitivity: "low",
          risk_score: 0,
          finding_count: 0,
          in_attack_path: true,
          is_virtual: true,
        },
        {
          id: "i-1",
          resource_id: "uuid-1",
          resource_uid: "i-1",
          label: "prod-bastion",
          resource_type: "ec2_instance",
          region: "us-east-1",
          is_public: true,
          sensitivity: "high",
          risk_score: 88,
          finding_count: 2,
          in_attack_path: true,
          is_virtual: false,
        },
      ],
      edges: [
        {
          id: "e-1",
          source: "internet:0.0.0.0/0",
          target: "i-1",
          edge_type: "EXPOSES_TO_INTERNET",
          is_exploitable: true,
          condition_status: "confirmed",
          label: "Exposes To Internet",
          in_highlighted_path: true,
          metadata: {},
        },
      ],
    };

    const { nodes, edges } = layoutScanGraph(graph);
    expect(nodes).toHaveLength(2);
    expect(edges).toHaveLength(1);
    const inet = nodes.find((n) => n.id === "internet:0.0.0.0/0")!;
    const ec2 = nodes.find((n) => n.id === "i-1")!;
    expect(inet.position.x).toBeLessThan(ec2.position.x);
    expect(ec2.data.highlighted).toBe(true);
    expect(edges[0].animated).toBe(true);
  });
});
