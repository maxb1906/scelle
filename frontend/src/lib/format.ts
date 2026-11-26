export function bytes(n: number): string {
  if (!n) return '—'
  const u = ['o', 'Ko', 'Mo', 'Go', 'To']
  let i = 0
  let v = n
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`
}

export function groupHash(h: string): string[] {
  const out: string[] = []
  for (let i = 0; i < h.length; i += 8) out.push(h.slice(i, i + 8))
  return out
}

export function duration(ms: number): string {
  if (ms < 1000) return `${ms} ms`
  const s = ms / 1000
  if (s < 60) return `${s.toFixed(1)} s`
  return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`
}

export function utc(ts: string): string {
  return ts ? ts.replace('T', ' ').replace(/\.\d+/, '').replace('Z', ' UTC') : ''
}

/** Value for <input type="datetime-local"> from a Date, in local time. */
export function localInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}
