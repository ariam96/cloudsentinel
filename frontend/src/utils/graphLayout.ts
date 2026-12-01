import dagre from "@dagrejs/dagre";
import { MarkerType, type Edge, type Node } from "@xyflow/react";
import type { GraphEdgeData, GraphNodeData, ScanGraphResponse } from "../types/api";

export type ResourceFlowNode = Node<{
  graphNode: GraphNodeData;
  highlighted: boolean;
}>;

export type ResourceFlowEdge = Edge<{
  graphEdge: GraphEdgeData;
}>;

const NODE_WIDTH = 240;
const NODE_HEIGHT = 86;

export function layoutScanGraph(graph: ScanGraphResponse): {
  nodes: ResourceFlowNode[];
  edges: ResourceFlowEdge[];
} {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: "LR", nodesep: 48, ranksep: 95, marginx: 24, marginy: 24 });

  const highlightedNodes = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.in_highlighted_path) {
      highlightedNodes.add(edge.source);
      highlightedNodes.add(edge.target);
    }
  }

  for (const n of graph.nodes) {
    g.setNode(n.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  }
  for (const e of graph.edges) {
    g.setEdge(e.source, e.target);
  }

  dagre.layout(g);

  const nodes: ResourceFlowNode[] = graph.nodes.map((n) => {
    const pos = g.node(n.id);
    return {
      id: n.id,
      type: "resourceNode",
      position: {
        x: (pos?.x ?? 0) - NODE_WIDTH / 2,
        y: (pos?.y ?? 0) - NODE_HEIGHT / 2,
      },
      data: {
        graphNode: n,
        highlighted: highlightedNodes.has(n.id),
      },
    };
  });

  const hasHighlight = graph.highlighted_path_id !== null && highlightedNodes.size > 0;

  const edges: ResourceFlowEdge[] = graph.edges.map((e) => {
    const isHighlighted = e.in_highlighted_path;
    const isConditional = e.condition_status === "conditional";

    let stroke = "#475569";
    if (isHighlighted) {
      stroke = isConditional ? "#f59e0b" : "#ef4444";
    } else if (e.is_exploitable) {
      stroke = isConditional ? "#b45309" : "#dc2626";
    }

    const opacity = hasHighlight && !isHighlighted ? 0.25 : 1;

    return {
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.is_exploitable ? e.label : undefined,
      animated: isHighlighted,
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: stroke,
        width: 18,
        height: 18,
      },
      style: {
        stroke,
        strokeWidth: isHighlighted ? 2.8 : e.is_exploitable ? 1.8 : 1.1,
        strokeDasharray: !e.is_exploitable ? "4 4" : isConditional ? "6 3" : undefined,
        opacity,
      },
      labelStyle: {
        fill: "#e2e8f0",
        fontSize: 11,
        fontWeight: isHighlighted ? 600 : 400,
      },
      labelBgStyle: {
        fill: "#0f172a",
        fillOpacity: 0.92,
      },
      labelBgPadding: [6, 3],
      labelBgBorderRadius: 4,
      data: { graphEdge: e },
    };
  });

  return { nodes, edges };
}
