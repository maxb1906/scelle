<script lang="ts">
  import { t } from './i18n.svelte'
  let { html, onclose }: { html: string; onclose: () => void } = $props()
  let frame: HTMLIFrameElement

  function print() {
    frame?.contentWindow?.focus()
    frame?.contentWindow?.print()
  }

  function onkey(e: KeyboardEvent) {
    if (e.key === 'Escape') onclose()
  }
</script>

<svelte:window onkeydown={onkey} />

<div class="backdrop" role="presentation" onclick={onclose}></div>
<div class="modal" role="dialog" aria-modal="true" aria-label={t('Fiche de scellé')}>
  <div class="bar">
    <b>{t('Fiche de scellé')}</b>
    <div>
      <button class="primary" onclick={print}>{t('Imprimer')}</button>
      <button onclick={onclose}>{t('Fermer')}</button>
    </div>
  </div>
  <!-- No script in the sheet; same-origin only so that the parent can call print(). -->
  <iframe bind:this={frame} title={t('Fiche de scellé')} srcdoc={html} sandbox="allow-same-origin allow-modals"></iframe>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(10, 20, 30, 0.5);
  }
  .modal {
    position: fixed;
    inset: 24px 48px;
    background: var(--card);
    border-radius: 10px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.3);
  }
  .bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 10px 16px;
    border-bottom: 1px solid var(--line);
  }
  .bar div {
    display: flex;
    gap: 8px;
  }
  iframe {
    flex: 1;
    border: 0;
    background: #fff;
  }
</style>
