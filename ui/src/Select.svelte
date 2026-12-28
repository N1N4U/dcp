<script>
  let {
    options = [],
    value = $bindable(""),
    placeholder = "Select...",
    onchange = () => {},
  } = $props();

  let open = $state(false);
  let selectedLabel = $derived(
    options.find((o) => o.value === value)?.label ?? placeholder
  );

  function pick(opt) {
    value = opt.value;
    open = false;
    onchange(opt.value);
  }

  function handleWindowClick() {
    if (open) open = false;
  }
</script>

<svelte:window onclick={handleWindowClick} />

<div class="csel" onclick={(e) => e.stopPropagation()} role="presentation">
  <button
    type="button"
    class="csel-trigger {open ? 'open' : ''}"
    onclick={() => (open = !open)}
  >
    <span class="csel-label">{selectedLabel}</span>
    <svg class="csel-chev" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9" /></svg>
  </button>

  {#if open}
    <div class="csel-menu">
      {#each options as opt}
        <button
          type="button"
          class="csel-opt {opt.value === value ? 'active' : ''}"
          onclick={() => pick(opt)}
        >
          <span>{opt.label}</span>
          {#if opt.value === value}
            <svg class="csel-check" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12" /></svg>
          {/if}
        </button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .csel {
    position: relative;
    min-width: 148px;
  }

  .csel-trigger {
    width: 100%;
    height: 36px;
    padding: 0 11px;
    border: 1px solid var(--line-strong);
    border-radius: 8px;
    background: var(--card-inner);
    color: var(--fg);
    font-size: 13px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    cursor: pointer;
    transition: border-color 0.15s ease, background 0.15s ease;
  }

  .csel-trigger:hover,
  .csel-trigger.open {
    border-color: var(--accent);
    background: var(--hover);
  }

  .csel-label {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .csel-chev {
    width: 14px;
    height: 14px;
    stroke: var(--fg-muted);
    stroke-width: 2;
    fill: none;
    flex-shrink: 0;
    transition: transform 0.18s ease;
  }

  .csel-trigger.open .csel-chev {
    transform: rotate(180deg);
  }

  .csel-menu {
    position: absolute;
    top: calc(100% + 5px);
    left: 0;
    right: 0;
    z-index: 60;
    background: #232327;
    border: 1px solid var(--line-strong);
    border-radius: 9px;
    padding: 4px;
    box-shadow: 0 12px 28px rgba(0, 0, 0, 0.5);
    display: flex;
    flex-direction: column;
    gap: 2px;
    animation: cselIn 0.14s ease-out;
  }

  .csel-opt {
    width: 100%;
    padding: 7px 10px;
    border: none;
    border-radius: 6px;
    background: transparent;
    color: var(--fg);
    font-size: 13px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    cursor: pointer;
    text-align: left;
    transition: background 0.12s ease;
  }

  .csel-opt:hover {
    background: var(--hover);
    color: #fff;
  }

  .csel-opt.active {
    background: rgba(0, 120, 212, 0.18);
    color: #fff;
    font-weight: 500;
  }

  .csel-check {
    width: 13px;
    height: 13px;
    stroke: #58a6ff;
    stroke-width: 2.5;
    fill: none;
    flex-shrink: 0;
  }

  @keyframes cselIn {
    from {
      opacity: 0;
      transform: translateY(-4px) scale(0.98);
    }
    to {
      opacity: 1;
      transform: translateY(0) scale(1);
    }
  }
</style>
