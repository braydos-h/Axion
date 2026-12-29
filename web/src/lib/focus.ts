export function focusableElements(container: HTMLElement | undefined): HTMLElement[] {
  if (!container) return [];
  return Array.from(container.querySelectorAll<HTMLElement>(
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), details > summary:first-child, [tabindex]:not([tabindex="-1"])',
  )).filter((element) => {
    const parent = element.parentElement;
    const disclosure = parent instanceof HTMLDetailsElement && element === parent.firstElementChild;
    const closedAncestor = (disclosure ? parent.parentElement : parent)?.closest('details:not([open])');
    return element.offsetParent !== null && !closedAncestor;
  });
}
