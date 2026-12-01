import type {
  AttackPathDetail,
  AttackPathListResponse,
  DashboardSummary,
  Environment,
  FindingDetail,
  FindingListResponse,
  FindingStatus,
  PostureTrendsResponse,
  ResourceDetail,
  ResourceListResponse,
  Scan,
  ScanComparison,
  ScanGraphResponse,
  ScanListResponse,
  TokenResponse,
  User,
} from "../types/api";

export class ApiError extends Error {
  status: number;
  title: string;
  requestId?: string;

  constructor(status: number, title: string, detail: string, requestId?: string) {
    super(detail);
    this.status = status;
    this.title = title;
    this.requestId = requestId;
  }
}

let inMemoryAccessToken: string | null = null;
let refreshPromise: Promise<TokenResponse | null> | null = null;

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

async function parseError(res: Response): Promise<ApiError> {
  try {
    const body = (await res.json()) as {
      title?: string;
      detail?: string;
      request_id?: string;
    };
    return new ApiError(
      res.status,
      body.title || res.statusText,
      body.detail || "Request failed",
      body.request_id
    );
  } catch {
    return new ApiError(res.status, res.statusText, "Request failed");
  }
}

export async function refreshSessionToken(): Promise<TokenResponse | null> {
  if (!refreshPromise) {
    refreshPromise = (async () => {
      const res = await fetch("/api/v1/auth/refresh", {
        method: "POST",
        credentials: "include",
      });
      if (!res.ok) {
        setAccessToken(null);
        return null;
      }
      const data = (await res.json()) as TokenResponse;
      setAccessToken(data.access_token);
      return data;
    })().finally(() => {
      refreshPromise = null;
    });
  }
  return refreshPromise;
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  retryOnAuth = true
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (inMemoryAccessToken && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${inMemoryAccessToken}`);
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: "include",
  });

  if (res.status === 401 && retryOnAuth && !path.includes("/auth/login")) {
    const refreshed = await refreshSessionToken();
    if (refreshed) {
      return request<T>(path, options, false);
    }
  }

  if (!res.ok) {
    throw await parseError(res);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") {
      sp.set(k, String(v));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

export const api = {
  login: async (email: string, password: string): Promise<TokenResponse> => {
    const data = await request<TokenResponse>(
      "/api/v1/auth/login",
      { method: "POST", body: JSON.stringify({ email, password }) },
      false
    );
    setAccessToken(data.access_token);
    return data;
  },

  logout: async (): Promise<void> => {
    try {
      await request<void>("/api/v1/auth/logout", { method: "POST" }, false);
    } finally {
      setAccessToken(null);
    }
  },

  me: (): Promise<User> => request<User>("/api/v1/auth/me"),

  listEnvironments: (): Promise<Environment[]> => request<Environment[]>("/api/v1/environments"),

  listScans: (params: { environment_id?: string; limit?: number; offset?: number } = {}) =>
    request<ScanListResponse>(`/api/v1/scans${qs(params)}`),

  triggerScan: (environment_id: string): Promise<Scan> =>
    request<Scan>("/api/v1/scans", {
      method: "POST",
      body: JSON.stringify({ environment_id }),
    }),

  compareScans: (baseline_id: string, target_id: string): Promise<ScanComparison> =>
    request<ScanComparison>(`/api/v1/scans/compare${qs({ baseline_id, target_id })}`),

  getDashboardSummary: (scan_id?: string): Promise<DashboardSummary> =>
    request<DashboardSummary>(`/api/v1/dashboard/summary${qs({ scan_id })}`),

  getDashboardTrends: (environment_id?: string, limit = 20): Promise<PostureTrendsResponse> =>
    request<PostureTrendsResponse>(`/api/v1/dashboard/trends${qs({ environment_id, limit })}`),

  listFindings: (
    scanId: string,
    params: {
      severity?: string;
      category?: string;
      confidence?: string;
      status?: string;
      rule_id?: string;
      q?: string;
      limit?: number;
      offset?: number;
    } = {}
  ): Promise<FindingListResponse> =>
    request<FindingListResponse>(`/api/v1/scans/${scanId}/findings${qs(params)}`),

  getFinding: (findingId: string): Promise<FindingDetail> =>
    request<FindingDetail>(`/api/v1/findings/${findingId}`),

  updateFindingStatus: (
    findingId: string,
    status: FindingStatus,
    note?: string
  ): Promise<FindingDetail> =>
    request<FindingDetail>(`/api/v1/findings/${findingId}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status, note }),
    }),

  listResources: (
    scanId: string,
    params: {
      type?: string;
      region?: string;
      is_public?: boolean;
      q?: string;
      limit?: number;
      offset?: number;
    } = {}
  ): Promise<ResourceListResponse> =>
    request<ResourceListResponse>(`/api/v1/scans/${scanId}/resources${qs(params)}`),

  getResource: (scanId: string, resourceId: string): Promise<ResourceDetail> =>
    request<ResourceDetail>(`/api/v1/scans/${scanId}/resources/${resourceId}`),

  listAttackPaths: (
    scanId: string,
    params: { min_severity?: string; confidence?: string; target_type?: string } = {}
  ): Promise<AttackPathListResponse> =>
    request<AttackPathListResponse>(`/api/v1/scans/${scanId}/attack-paths${qs(params)}`),

  getAttackPath: (pathId: string): Promise<AttackPathDetail> =>
    request<AttackPathDetail>(`/api/v1/attack-paths/${pathId}`),

  getScanGraph: (
    scanId: string,
    mode: "attack_paths" | "full_topology",
    pathId?: string
  ): Promise<ScanGraphResponse> =>
    request<ScanGraphResponse>(`/api/v1/scans/${scanId}/graph${qs({ mode, path_id: pathId })}`),
};
