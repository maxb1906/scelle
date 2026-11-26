export interface Drive {
  root: string
  label: string
  type: string
  freeBytes: number
  system: boolean
}

export interface KitInfo {
  found: boolean
  path: string
  label: string
  recipients: string[]
  signerId: string
  error?: string
}

export interface EnvInfo {
  version: string
  hostname: string
  elevated: boolean
  exeDir: string
  drives: Drive[]
  defaultDest: string
  kit: KitInfo
  webviewDir: string
  utcNow: string
  tzOffsetMin: number
}

export interface DestCheck {
  ok: boolean
  system: boolean
  exists: boolean
  freeBytes: number
  message: string
}

export interface CollectorInfo {
  name: string
  tier: number
  tierName: string
  needsAdmin: boolean
}

export interface Progress {
  tier: number
  tierName: string
  collector: string
  state: string
  message?: string
  elapsedMs: number
  done: number
  total: number
}

export interface TimelineEvent {
  horodatage_utc: string
  source: string
  type: string
  description: string
  utilisateur?: string
  pid?: number
  chemin?: string
  marquage: string
  raisons?: string[]
}

export interface Outcome {
  result: {
    ArchivePath: string
    SidecarPath: string
    ArchiveSHA256: string
    ArchiveSize: number
    ManifestSHA256: string
    SigningPublicKey: string
    SigningKeyID: string
    EphemeralKey: boolean
    Files: number
  }
  statuses: { name: string; tier: number; result: string; duration_ms: number; files: number; error?: string }[]
  summary: { total: number; inWindow: number; suspicious: number; toCheck: number; top: TimelineEvent[] | null }
  fichePath: string
  partial: boolean
  reasons: string[] | null
  durationMs: number
  timelineCount: number
}
