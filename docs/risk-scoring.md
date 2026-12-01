# Risk Scoring Model (`formula_version = 1.0`)

CloudSentinel computes deterministic, explainable scores on a `0` to `100` scale across three levels: individual resources, attack paths, and overall environment posture. Every API response includes a `score_breakdown` object listing each factor and its exact contribution.

## 1. Resource Risk Score ($R_{\text{res}} \in [0, 100]$)

Higher scores indicate greater risk.

### Components

1. **Finding Severity Base ($B_f$, capped at `55.0`)**
   - Base weights by severity: `critical = 38`, `high = 24`, `medium = 12`, `low = 5`, `informational = 1`.
   - Findings tagged `potential` are scaled by `0.65`; `confirmed` findings use `1.00`.
   - Effective weights are sorted descending and summed with diminishing returns:
     $$B_f = \min\!\left(55.0,\; \sum_{k=1}^{n} w_k \cdot 0.75^{k-1}\right)$$
   - If a resource has `0` direct findings but participates in an attack path (for example, an IAM role whose broad policy is scored on the policy resource), a contextual base of $10.0 \times M_{\text{sens}}$ is applied.

2. **Context Multipliers**
   - **Internet exposure ($M_{\text{net}}$):** `1.30` (confirmed internet-reachable EC2/RDS), `1.25` (other public asset), `1.15` (RDS `PubliclyAccessible` without open SG/IGW), `1.10` (EC2 in public subnet with restricted SG), `1.00` (private).
   - **Privilege level ($M_{\text{priv}}$):** `1.25` (full wildcard admin or privilege escalation), `1.12` (broad high-impact service wildcard), `1.00` (scoped / none).
   - **Asset sensitivity ($M_{\text{sens}}$):** `critical = 1.25`, `high = 1.12`, `medium = 1.05`, `low = 1.00`.

3. **Graph Bonuses**
   - **Attack path reachability ($G_{\text{path}}$):** `+12.0` if on a confirmed attack path, `+6.0` if on a conditional path, `0.0` otherwise.
   - **Blast radius ($G_{\text{blast}}$):** $+\min(12.0,\; 4.0 \times \text{reachable\_sensitive\_targets})$.

### Formula

$$R_{\text{res}} = \min\!\left(100.0,\; \text{round}\!\left(B_f \cdot M_{\text{net}} \cdot M_{\text{priv}} \cdot M_{\text{sens}} + G_{\text{path}} + G_{\text{blast}},\; 2\right)\right)$$

## 2. Attack Path Risk Score ($R_{\text{path}} \in [0, 100]$)

- **Severity base:** `critical = 55`, `high = 42`, `medium = 28`, `low = 15`, `informational = 5`.
- **Confidence multiplier:** `1.00` (`confirmed`) or `0.80` (`potential`).
- **Entry exposure multiplier:** `1.20` (public internet `0.0.0.0/0`) or `1.10` (external AWS account).
- **Path brevity multiplier:** $\max(0.80,\; 1.05 - 0.05 \cdot (\text{hops} - 1))$. Shorter paths require fewer attacker steps and score higher.
- **Endpoint risk contribution:** $\min(25.0,\; 0.25 \cdot R_{\text{target}} + 0.10 \cdot R_{\text{entry}})$.

## 3. Environment Posture Score ($P_{\text{env}} \in [0, 100]$)

Higher scores indicate healthier security posture (`100` = clean baseline).

- Starts at `100.0` and subtracts capped penalties:
  - Critical attack paths: `-14.0` each (`0.5x` if potential), cap `-42.0`.
  - High / medium attack paths: `-8.0` / `-4.0` each (`0.5x` if potential), cap `-20.0`.
  - Findings (`0.6x` if potential): critical `-6.0` (cap `-24.0`), high `-3.5` (cap `-14.0`), medium `-1.5` (cap `-7.5`), low `-0.5` (cap `-2.5`).
- **Grades:** `A` (`>= 90`), `B` (`>= 80`), `C` (`>= 65`), `D` (`>= 50`), `F` (`< 50`).
