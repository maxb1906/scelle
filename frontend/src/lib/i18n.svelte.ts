// Interface en français, néerlandais, anglais et allemand. Les textes sont écrits en
// français dans les composants : t('…') les traduit d'après i18n.json
// (clé = texte français, variables {nom}). Repli nl → en → fr (contrat des
// suites). TestFrontendI18n (Go) vérifie que chaque clé est traduite.
import dict from './i18n.json'

export type Lang = 'fr' | 'nl' | 'en' | 'de'
const D = dict as Record<string, { nl: string; en: string; de?: string }>

function detect(): Lang {
  try {
    const saved = localStorage.getItem('scelle.lang')
    if (saved === 'fr' || saved === 'nl' || saved === 'en' || saved === 'de') return saved
  } catch {
    /* stockage indisponible */
  }
  const n = (navigator.language || 'fr').toLowerCase()
  return n.startsWith('nl') ? 'nl' : n.startsWith('en') ? 'en' : n.startsWith('de') ? 'de' : 'fr'
}

const st = $state({ lang: detect() })

export function lang(): Lang {
  return st.lang
}

export function setLang(l: Lang) {
  st.lang = l
  document.documentElement.lang = l
  try {
    localStorage.setItem('scelle.lang', l)
  } catch {
    /* stockage indisponible */
  }
}

export function t(fr: string, vars: Record<string, string | number | null | undefined> = {}): string {
  const e = D[fr]
  let s = st.lang === 'fr' || !e ? fr : st.lang === 'nl' ? e.nl || e.en || fr : st.lang === 'de' ? e.de || e.en || fr : e.en || fr
  for (const [k, v] of Object.entries(vars)) s = s.replaceAll('{' + k + '}', v == null ? '' : String(v))
  return s
}
