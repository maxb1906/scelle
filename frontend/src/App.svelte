<script lang="ts">
  import { onMount } from 'svelte'
  import {
    Environment,
    CheckDestination,
    StartCollection,
    Collectors,
    FicheHTML,
    RelaunchAdmin,
    Cancel,
    Quit
  } from '../wailsjs/go/main/App'
  import { EventsOn } from '../wailsjs/runtime/runtime'
  import type { EnvInfo, DestCheck, CollectorInfo, Progress, Outcome } from './lib/types'
  import { bytes, groupHash, duration, utc, localInput } from './lib/format'
  import FicheModal from './lib/FicheModal.svelte'
  import { t, lang, setLang, type Lang } from './lib/i18n.svelte'

  const steps = ['Dossier', 'Destination', 'Profil', 'Collecte', 'Résultat']
  const langs: Lang[] = ['fr', 'nl', 'en', 'de']
  let step = $state(0)
  let env = $state<EnvInfo | null>(null)
  let error = $state('')

  // Step 1
  let caseNumber = $state('')
  let operator = $state('')
  let reason = $state('')
  let refInput = $state('')
  let refTime = $state('') // RFC 3339 UTC
  let refTakenAt = $state('')
  let refOffset = $derived(refTime && refTakenAt ? (Date.parse(refTakenAt) - Date.parse(refTime)) / 1000 : null)

  // Step 2
  let outDir = $state('')
  let subFolder = $state('')
  let forceSystem = $state(false)
  let check = $state<DestCheck | null>(null)
  let passphrase = $state('')
  let passphrase2 = $state('')
  let finalDir = $derived(joinPath(outDir, subFolder))

  // Step 3
  let profile = $state<'rapide' | 'complet'>('rapide')
  let windowSel = $state('48h')

  // Step 4
  let collectors = $state<CollectorInfo[]>([])
  let states = $state<Record<string, Progress>>({})
  let done = $state(0)
  let total = $state(0)
  let startedAt = $state(0)
  let now = $state(Date.now())
  let running = $state(false)

  // Step 5
  let outcome = $state<Outcome | null>(null)
  let showFiche = $state(false)
  let ficheHTML = $state('')

  function joinPath(dir: string, sub: string): string {
    const d = dir.trim()
    const s = sub.trim().replace(/[\\/:*?"<>|]+/g, '_')
    if (!s) return d
    return d.endsWith('\\') || d.endsWith('/') ? d + s : d + '\\' + s
  }

  onMount(() => {
    Environment().then((e) => {
      env = e as unknown as EnvInfo
      outDir = env.defaultDest || ''
    })
    Collectors().then((c) => (collectors = c as unknown as CollectorInfo[]))
    const offs = [
      EventsOn('progress', (p: Progress) => {
        states[p.collector] = p
        done = p.done
        total = p.total
      }),
      EventsOn('done', (o: Outcome) => {
        outcome = o
        running = false
        step = 4
      }),
      EventsOn('failed', (msg: string) => {
        running = false
        error = msg
        step = 2
      })
    ]
    const tick = setInterval(() => (now = Date.now()), 250)
    return () => {
      clearInterval(tick)
      offs.forEach((off) => off())
    }
  })

  $effect(() => {
    const dir = finalDir
    if (!dir) {
      check = null
      return
    }
    CheckDestination(dir).then((c) => (check = c as unknown as DestCheck))
  })

  function validateRef() {
    if (!refInput) return
    const d = new Date(refInput)
    if (isNaN(d.getTime())) return
    refTime = d.toISOString()
    refTakenAt = new Date().toISOString()
  }

  function prefillRef() {
    refInput = localInput(new Date(Date.now() + 60_000)).slice(0, 16) + ':00'
  }

  let caseOK = $derived(caseNumber.trim() !== '' && operator.trim() !== '')
  let encOK = $derived(!!env?.kit.found || (passphrase.length >= 12 && passphrase === passphrase2))
  let destOK = $derived(!!check && (check.ok || (check.system && forceSystem)))

  async function start() {
    error = ''
    states = {}
    done = 0
    total = collectors.length
    try {
      await StartCollection({
        caseNumber: caseNumber.trim(),
        operator: operator.trim(),
        reason: reason.trim(),
        refTime,
        refTakenAt,
        outDir: finalDir,
        forceSystem,
        profile,
        window: windowSel,
        passphrase: env?.kit.found ? '' : passphrase
      } as any)
      startedAt = Date.now()
      running = true
      step = 3
    } catch (e) {
      error = String(e)
    }
  }

  async function openFiche() {
    ficheHTML = await FicheHTML()
    showFiche = true
  }

  function reset() {
    outcome = null
    states = {}
    passphrase = ''
    passphrase2 = ''
    caseNumber = ''
    reason = ''
    refInput = refTime = refTakenAt = ''
    step = 0
  }

  let tiers = $derived.by(() => {
    const m = new Map<number, { name: string; items: CollectorInfo[] }>()
    for (const c of collectors) {
      if (!m.has(c.tier)) m.set(c.tier, { name: c.tierName, items: [] })
      m.get(c.tier)!.items.push(c)
    }
    return [...m.entries()].sort((a, b) => a[0] - b[0])
  })

  const stateLabel: Record<string, string> = {
    start: 'en cours',
    ok: 'terminé',
    error: 'erreur',
    timeout: 'délai dépassé',
    skipped: 'non exécuté'
  }
</script>

<div class="shell">
  <header>
    <div class="brand">
      <span class="seal" aria-hidden="true">S</span>
      <div>
        <h1>Scellé</h1>
        <div class="tag">{t("Figer l'état d'une machine Windows en quelques secondes, sans y toucher.")}</div>
      </div>
    </div>
    <div class="langs" role="group" aria-label="Langue / Taal / Language">
      {#each langs as l}<button class:selected={lang() === l} onclick={() => setLang(l)}>{l.toUpperCase()}</button>{/each}
    </div>
    {#if env}
      <div class="machine">
        <span>{env.hostname}</span>
        <span class="pill {env.elevated ? 'ok' : 'warn'}">{env.elevated ? t('Administrateur') : t('Non administrateur')}</span>
        <span class="ver">v{env.version}</span>
      </div>
    {/if}
  </header>

  <nav class="stepper" aria-label={t('Étapes')}>
    {#each steps as s, i}
      <div class="st" class:active={i === step} class:past={i < step}>
        <span class="num">{i < step ? '✓' : i + 1}</span>{t(s)}
      </div>
    {/each}
  </nav>

  <main>
    {#if env && !env.elevated && step < 3}
      <div class="banner warn admin">
        <div>
          <b>{t('Collecte partielle.')}</b> {t("Sans droits administrateur, Scellé ne peut pas relever le journal Security, le Prefetch, l'Amcache, les abonnements WMI ni les ruches des autres profils. La collecte sera signalée comme partielle.")}
        </div>
        <button onclick={() => RelaunchAdmin().catch((e) => (error = String(e)))}>{t('Relancer en administrateur')}</button>
      </div>
    {/if}
    {#if error}
      <div class="banner danger" role="alert">{error}</div>
    {/if}

    {#if step === 0}
      <section class="card">
        <h2>1. {t('Dossier')}</h2>
        <p class="hint">{t('Ces informations figurent dans le manifeste, le journal chaîné et la fiche de scellé.')}</p>
        <div class="grid2">
          <div>
            <label for="case">{t('N° de dossier')} *</label>
            <input id="case" bind:value={caseNumber} placeholder="2026-042" autocomplete="off" />
          </div>
          <div>
            <label for="op">{t('Opérateur')} *</label>
            <input id="op" bind:value={operator} placeholder={t('Nom Prénom')} autocomplete="off" />
          </div>
        </div>
        <div class="field">
          <label for="reason">{t('Motif')}</label>
          <textarea id="reason" bind:value={reason} placeholder={t('Alerte antivirus, clic sur une pièce jointe, processus inconnu…')}></textarea>
        </div>
        <div class="field">
          <label for="ref">{t('Heure de référence')} <span class="hint">({t('facultatif : lue sur une horloge fiable, téléphone ou montre')})</span></label>
          <div class="row">
            <input id="ref" type="datetime-local" step="1" bind:value={refInput} />
            <button onclick={prefillRef} title={t("Pré-remplir avec la prochaine minute de l'horloge système")}>{t('Prochaine minute')}</button>
            <button class="primary" onclick={validateRef} disabled={!refInput}>{t('Valider maintenant')}</button>
          </div>
          <p class="hint">{t("Saisir l'heure affichée par l'horloge fiable puis cliquer « Valider maintenant » à l'instant exact où elle s'affiche : Scellé calcule le décalage de l'horloge de la machine.")}</p>
          {#if refOffset !== null}
            <div class="banner {Math.abs(refOffset) > 120 ? 'warn' : 'ok'}">
              {t("Décalage de l'horloge de la machine :")} <b>{refOffset > 0 ? '+' : ''}{refOffset.toFixed(0)} s</b>
              {Math.abs(refOffset) > 120 ? ' — ' + t("horloge à corriger lors de l'analyse.") : ''}
            </div>
          {/if}
        </div>
        <div class="banner info">
          {t("L'archive contient des données personnelles (comptes, historique DNS, lignes de commande). Elle est toujours chiffrée et n'est jamais envoyée automatiquement.")}
        </div>
        <div class="actions">
          <button class="primary" disabled={!caseOK} onclick={() => (step = 1)}>{t('Continuer')}</button>
        </div>
      </section>
    {:else if step === 1}
      <section class="card">
        <h2>2. {t('Destination')}</h2>
        <p class="hint">{t("Choisir un support externe (clé USB, disque externe, partage réseau). Rien n'est écrit sur le volume système de la machine analysée.")}</p>
        <div class="drives">
          {#each env?.drives ?? [] as d}
            <button
              class="drive"
              class:selected={outDir.toUpperCase().startsWith(d.root.toUpperCase())}
              class:sys={d.system}
              onclick={() => (outDir = d.root)}
            >
              <span class="root">{d.root}</span>
              <span class="lbl">{d.label || (d.type === 'removable' ? t('Amovible') : d.type === 'network' ? t('Réseau') : t('Disque'))}</span>
              <span class="hint">{d.system ? t('Volume système') : t('{taille} libres', { taille: bytes(d.freeBytes) })}</span>
            </button>
          {/each}
        </div>
        <div class="grid2">
          <div>
            <label for="dir">{t('Dossier de sortie')}</label>
            <input id="dir" class="mono" bind:value={outDir} placeholder="E:\" />
          </div>
          <div>
            <label for="sub">{t('Sous-dossier')} <span class="hint">({t('facultatif')})</span></label>
            <input id="sub" bind:value={subFolder} placeholder={caseNumber || t('dossier')} />
          </div>
        </div>
        {#if check}
          <p class="hint mono">→ {finalDir}</p>
          {#if check.system}
            <div class="banner danger">{t(check.message)}</div>
            <label class="check"><input type="checkbox" bind:checked={forceSystem} /> {t("Forcer l'écriture sur le volume système (déconseillé, consigné dans le manifeste)")}</label>
          {:else if check.message}
            <div class="banner warn">{t(check.message)}</div>
          {/if}
        {/if}

        <h3>{t('Chiffrement')}</h3>
        {#if env?.kit.found}
          <div class="banner ok">
            {t('Trousse')} <b>{env.kit.label || 'scelle.json'}</b> : {t('archive chiffrée pour {n} destinataire(s) age', { n: env.kit.recipients.length })}{#if env.kit.signerId},
              {t('manifeste signé par la clé')} <span class="mono">{env.kit.signerId}</span>{/if}.
            <div class="hint mono">{env.kit.recipients.join(' · ')}</div>
          </div>
        {:else}
          <div class="banner warn">
            {t('Aucune trousse')} <span class="mono">scelle.json</span> {t("à côté de l'exécutable")}{env?.kit.error ? ` (${env.kit.error})` : ''} : {t("l'archive sera chiffrée par mot de passe (age/scrypt). Ce mot de passe devra être transmis à l'analyste par un autre canal.")}
          </div>
          <div class="grid2">
            <div>
              <label for="pw">{t('Mot de passe (12 caractères min.)')}</label>
              <input id="pw" type="password" bind:value={passphrase} autocomplete="new-password" />
            </div>
            <div>
              <label for="pw2">{t('Confirmation')}</label>
              <input id="pw2" type="password" bind:value={passphrase2} autocomplete="new-password" />
            </div>
          </div>
          {#if passphrase && passphrase.length < 12}<p class="hint">{t('Encore {n} caractère(s).', { n: 12 - passphrase.length })}</p>{/if}
          {#if passphrase2 && passphrase !== passphrase2}<p class="hint" style="color:var(--danger)">{t('Les mots de passe diffèrent.')}</p>{/if}
        {/if}
        <div class="actions">
          <button onclick={() => (step = 0)}>{t('Retour')}</button>
          <button class="primary" disabled={!destOK || !encOK} onclick={() => (step = 2)}>{t('Continuer')}</button>
        </div>
      </section>
    {:else if step === 2}
      <section class="card">
        <h2>3. {t('Profil')}</h2>
        <div class="profiles">
          <button class="prof" class:selected={profile === 'rapide'} onclick={() => (profile = 'rapide')}>
            <b>{t('Rapide')}</b><span>~30 s</span>
            <span class="hint">{t('Réseau, processus (images hachées et vérifiées), DNS, persistance, Prefetch, Shimcache, Amcache, journaux. DLL listées sans hachage.')}</span>
          </button>
          <button class="prof" class:selected={profile === 'complet'} onclick={() => (profile = 'complet')}>
            <b>{t('Complet')}</b><span>{t('quelques minutes')}</span>
            <span class="hint">{t("Tout le profil rapide + hachage et signature de chaque DLL chargée, vérification de tous les services, copie brute des ruches et de l'Amcache.")}</span>
          </button>
        </div>
        <label for="win">{t('Fenêtre de la timeline et des journaux')}</label>
        <div class="seg" id="win">
          {#each [['6h', '6 h'], ['24h', '24 h'], ['48h', '48 h'], ['7d', '7 jours'], ['all', 'Tout']] as [v, l]}
            <button class:selected={windowSel === v} onclick={() => (windowSel = v)}>{t(l)}</button>
          {/each}
        </div>
        <dl class="recap">
          <dt>{t('Dossier')}</dt><dd>{caseNumber} — {operator}</dd>
          <dt>{t('Sortie')}</dt><dd class="mono">{finalDir}</dd>
          <dt>{t('Chiffrement')}</dt><dd>{env?.kit.found ? t("age, clé publique de l'analyste") : t('age, mot de passe')}</dd>
          <dt>{t('Droits')}</dt><dd>{env?.elevated ? t('administrateur') : t('non administrateur (collecte partielle)')}</dd>
        </dl>
        <div class="actions">
          <button onclick={() => (step = 1)}>{t('Retour')}</button>
          <button class="primary big" onclick={start}>{t('Lancer la collecte')}</button>
        </div>
      </section>
    {:else if step === 3}
      <section class="card">
        <div class="progress-head">
          <h2>4. {t('Collecte en cours')}</h2>
          <div class="counter"><b>{done}</b> / {total} — {duration(now - startedAt)}</div>
        </div>
        <div class="bar"><div style="width:{total ? (100 * done) / total : 0}%"></div></div>
        <p class="hint">{t("Ordre de volatilité (RFC 3227) : le plus volatil d'abord. Chaque collecteur a un délai maximal ; une erreur n'arrête pas la collecte.")}</p>
        <div class="tiers">
          {#each tiers as [tier, g]}
            <div class="tier">
              <div class="tier-name">{tier}. {t(g.name)}</div>
              {#each g.items as c}
                {@const s = states[c.name]}
                <div class="coll state-{s?.state ?? 'wait'}">
                  <span class="dot"></span>
                  <span class="cname">{c.name}</span>
                  <span class="cstate">{s ? t(stateLabel[s.state] ?? s.state) : t('en attente')}{s && s.state !== 'start' && s.elapsedMs ? ` · ${duration(s.elapsedMs)}` : ''}</span>
                  {#if s?.message}<span class="cmsg" title={s.message}>{s.message}</span>{/if}
                </div>
              {/each}
            </div>
          {/each}
        </div>
        {#if done >= total && running}
          <p class="banner info">{t("Construction de la timeline, de la fiche et scellement de l'archive…")}</p>
        {/if}
        <div class="actions">
          <button class="danger" onclick={() => Cancel()}>{t('Annuler (aucune archive produite)')}</button>
        </div>
      </section>
    {:else if step === 4 && outcome}
      <section class="card">
        <h2>5. {t('Résultat')}</h2>
        {#if outcome.partial}
          <div class="banner warn">
            <b>{t('Collecte partielle.')}</b>
            <ul>{#each outcome.reasons ?? [] as r}<li>{t(r)}</li>{/each}</ul>
          </div>
        {:else}
          <div class="banner ok">{t('Collecte complète, archive scellée en {duree}.', { duree: duration(outcome.durationMs) })}</div>
        {/if}
        <div class="hashbox">
          <div class="hint">{t("Empreinte SHA-256 de l'archive — à reporter sur la fiche et à comparer à réception")}</div>
          <div class="hash mono">{#each groupHash(outcome.result.ArchiveSHA256) as g}<span>{g}</span>{/each}</div>
        </div>
        <dl class="recap">
          <dt>{t('Archive')}</dt><dd class="mono">{outcome.result.ArchivePath} ({bytes(outcome.result.ArchiveSize)})</dd>
          <dt>{t('Empreinte')}</dt><dd class="mono">{outcome.result.SidecarPath}</dd>
          <dt>{t('Fiche')}</dt><dd class="mono">{outcome.fichePath}</dd>
          <dt>{t('Signature')}</dt><dd>{t('clé')} <span class="mono">{outcome.result.SigningKeyID}</span>{outcome.result.EphemeralKey ? ' (' + t('éphémère : la fiche imprimée fait foi') + ')' : ''}</dd>
          <dt>{t('Fichiers scellés')}</dt><dd>{outcome.result.Files}</dd>
        </dl>
        <div class="actions left">
          <button class="primary" onclick={openFiche}>{t('Imprimer la fiche')}</button>
        </div>

        <h3>{t('Aperçu de la timeline')}</h3>
        <p class="hint">
          {t('{n} événements, {f} dans la fenêtre ;', { n: outcome.timelineCount, f: outcome.summary.inWindow })}
          <b style="color:var(--danger)">{t('{n} suspect(s)', { n: outcome.summary.suspicious })}</b>, {t('{n} à vérifier.', { n: outcome.summary.toCheck })}
          {t("Un marquage est une aide au tri, pas un verdict. La timeline complète (timeline.html) est dans l'archive.")}
        </p>
        {#if outcome.summary.top?.length}
          <table class="tl">
            <thead><tr><th>{t('Horodatage')}</th><th>{t('Source')}</th><th>{t('Description')}</th><th>{t('Marquage')}</th></tr></thead>
            <tbody>
              {#each outcome.summary.top as e}
                <tr>
                  <td class="mono nowrap">{utc(e.horodatage_utc)}</td>
                  <td>{e.source}</td>
                  <td>{e.description}{#if e.raisons?.length}<div class="reasons">⚑ {e.raisons.join(' · ')}</div>{/if}</td>
                  <td><span class="badge {e.marquage}">{e.marquage === 'a_verifier' ? t('à vérifier') : t(e.marquage)}</span></td>
                </tr>
              {/each}
            </tbody>
          </table>
        {:else}
          <p class="banner ok">{t('Aucun élément marqué.')}</p>
        {/if}
        <details>
          <summary>{t('Détail des collecteurs')}</summary>
          <table class="tl">
            <tbody>
              {#each outcome.statuses as s}
                <tr><td>{s.tier}</td><td>{s.name}</td><td>{t(stateLabel[s.result] ?? s.result)}</td><td>{duration(s.duration_ms)}</td><td>{t('{n} fichier(s)', { n: s.files })}</td><td class="hint">{s.error ?? ''}</td></tr>
              {/each}
            </tbody>
          </table>
        </details>
        <div class="actions">
          <button onclick={reset}>{t('Nouvelle collecte')}</button>
          <button onclick={() => Quit()}>{t('Quitter')}</button>
        </div>
      </section>
    {/if}
  </main>
</div>

{#if showFiche}
  <FicheModal html={ficheHTML} onclose={() => (showFiche = false)} />
{/if}

<style>
  .shell {
    display: flex;
    flex-direction: column;
    height: 100%;
  }
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 14px 24px;
    background: #13263b;
    color: #fff;
  }
  .brand {
    display: flex;
    gap: 12px;
    align-items: center;
  }
  .seal {
    width: 38px;
    height: 38px;
    border-radius: 50%;
    background: #a4231b;
    color: #fff;
    display: grid;
    place-items: center;
    font-weight: 800;
    font-size: 20px;
    box-shadow: inset 0 0 0 3px #c9473f;
  }
  h1 {
    font-size: 19px;
  }
  .tag {
    font-size: 12.5px;
    opacity: 0.8;
  }
  .machine {
    display: flex;
    gap: 10px;
    align-items: center;
    font-size: 13px;
  }
  .ver {
    opacity: 0.6;
  }
  .pill {
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 12px;
    font-weight: 600;
  }
  .pill.ok {
    background: #d8efe3;
    color: #145236;
  }
  .pill.warn {
    background: #ffe9b8;
    color: #6b4600;
  }
  .stepper {
    display: flex;
    gap: 4px;
    padding: 10px 24px;
    background: var(--card);
    border-bottom: 1px solid var(--line);
  }
  .st {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--mute);
    padding: 4px 12px 4px 4px;
    font-weight: 500;
  }
  .st .num {
    width: 24px;
    height: 24px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    border: 1px solid var(--line);
    font-size: 12px;
  }
  .st.active {
    color: var(--accent);
  }
  .st.active .num {
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }
  .st.past .num {
    background: var(--ok-soft);
    color: var(--ok);
    border-color: var(--ok);
  }
  main {
    flex: 1;
    overflow: auto;
    padding: 20px 24px 32px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-width: 1040px;
    width: 100%;
    margin: 0 auto;
  }
  .card {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: var(--radius);
    padding: 22px 24px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .card h2 {
    font-size: 18px;
  }
  .card h3 {
    font-size: 15px;
    margin-top: 8px;
  }
  .grid2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px;
  }
  .row {
    display: flex;
    gap: 8px;
  }
  .row input {
    max-width: 260px;
  }
  .admin {
    display: flex;
    justify-content: space-between;
    gap: 16px;
    align-items: center;
  }
  .admin button {
    white-space: nowrap;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    margin-top: 6px;
  }
  .actions.left {
    justify-content: flex-start;
  }
  .big {
    padding: 10px 24px;
    font-size: 15px;
  }
  .drives {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(160px, 1fr));
    gap: 10px;
  }
  .drive {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    padding: 12px;
    text-align: left;
  }
  .drive .root {
    font-size: 18px;
    font-weight: 700;
  }
  .drive.selected {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
    background: var(--accent-soft);
  }
  .drive.sys {
    border-style: dashed;
  }
  .check {
    display: flex;
    gap: 8px;
    align-items: center;
    font-weight: 400;
  }
  .check input {
    width: auto;
  }
  .profiles {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
  }
  .prof {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
    text-align: left;
    padding: 14px 16px;
  }
  .prof b {
    font-size: 16px;
  }
  .prof.selected,
  .seg button.selected {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--accent);
  }
  .seg {
    display: flex;
    gap: 6px;
  }
  .recap {
    display: grid;
    grid-template-columns: 150px 1fr;
    gap: 6px 14px;
    margin: 4px 0;
  }
  .recap dt {
    color: var(--mute);
  }
  .recap dd {
    margin: 0;
    word-break: break-all;
  }
  .progress-head {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
  }
  .counter {
    font-size: 15px;
    font-variant-numeric: tabular-nums;
  }
  .bar {
    height: 8px;
    border-radius: 999px;
    background: var(--line);
    overflow: hidden;
  }
  .bar div {
    height: 100%;
    background: var(--accent);
    transition: width 0.3s;
  }
  .tiers {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
    gap: 12px;
  }
  .tier {
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 10px 12px;
  }
  .tier-name {
    font-weight: 600;
    margin-bottom: 6px;
  }
  .coll {
    display: grid;
    grid-template-columns: 14px 1fr auto;
    align-items: center;
    gap: 2px 8px;
    padding: 3px 0;
  }
  .coll .cmsg {
    grid-column: 2 / 4;
    font-size: 12px;
    color: var(--mute);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .cstate {
    font-size: 12.5px;
    color: var(--mute);
  }
  .dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--line);
  }
  .state-start .dot {
    background: var(--accent);
    animation: pulse 1s infinite;
  }
  .state-ok .dot {
    background: var(--ok);
  }
  .state-error .dot,
  .state-timeout .dot {
    background: var(--danger);
  }
  .state-skipped .dot {
    background: var(--warn);
  }
  @keyframes pulse {
    50% {
      opacity: 0.3;
    }
  }
  .hashbox {
    border: 2px solid var(--ink);
    border-radius: 8px;
    padding: 14px 16px;
    background: #fafbfc;
  }
  .hash {
    font-size: 19px;
    font-weight: 700;
    letter-spacing: 0.04em;
    display: flex;
    flex-wrap: wrap;
    gap: 4px 14px;
    margin-top: 6px;
    user-select: all;
  }
  table.tl {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  .tl th,
  .tl td {
    text-align: left;
    padding: 6px 8px;
    border-bottom: 1px solid var(--line);
    vertical-align: top;
  }
  .tl th {
    font-size: 12px;
    color: var(--mute);
    text-transform: uppercase;
  }
  .nowrap {
    white-space: nowrap;
  }
  .reasons {
    color: var(--danger);
    font-size: 12px;
  }
  .badge {
    border-radius: 999px;
    padding: 1px 8px;
    font-size: 12px;
    white-space: nowrap;
  }
  .badge.suspect {
    background: var(--danger-soft);
    color: var(--danger);
    font-weight: 600;
  }
  .badge.a_verifier {
    background: var(--warn-soft);
    color: var(--warn);
  }
  .badge.info {
    background: var(--accent-soft);
    color: var(--accent);
  }
  details summary {
    cursor: pointer;
    color: var(--mute);
  }
  ul {
    margin: 4px 0 0;
    padding-left: 18px;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
</style>
