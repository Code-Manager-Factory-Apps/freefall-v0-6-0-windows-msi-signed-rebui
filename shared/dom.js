/** Create an element without parsing HTML strings. */
export function el(tagName, attributes = {}, children = []) {
  const node = document.createElement(tagName);
  for (const [name, value] of Object.entries(attributes ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name === 'className' || name === 'class') {
      node.className = String(value);
    } else if (name === 'text' || name === 'textContent') {
      node.textContent = String(value);
    } else if (name === 'dataset' && typeof value === 'object') {
      for (const [key, dataValue] of Object.entries(value)) {
        if (dataValue !== undefined && dataValue !== null) node.dataset[key] = String(dataValue);
      }
    } else if (name.startsWith('on') && typeof value === 'function') {
      node.addEventListener(name.slice(2).toLowerCase(), value);
    } else if (['value', 'checked', 'disabled', 'selected', 'multiple', 'required', 'readOnly', 'tabIndex'].includes(name)) {
      node[name] = value;
    } else {
      node.setAttribute(name, value === true ? '' : String(value));
    }
  }
  appendChildren(node, children);
  return node;
}

function appendChildren(parent, children) {
  const values = Array.isArray(children) ? children : [children];
  for (const child of values) {
    if (child === undefined || child === null || child === false) continue;
    if (Array.isArray(child)) appendChildren(parent, child);
    else if (child instanceof Node) parent.append(child);
    else parent.append(document.createTextNode(String(child)));
  }
}

/** Remove all children from a node and return it for convenient reuse. */
export function clear(node) {
  while (node?.firstChild) node.removeChild(node.firstChild);
  return node;
}

/** Build a consistently styled, accessible status badge. */
export function badge(label, status = '') {
  const raw = String(status || label || 'neutral').toLowerCase().replace(/^status-/, '');
  const tone = raw.replace(/[^a-z0-9_-]+/g, '-');
  return el('span', {
    className: `badge status-${tone}`,
    role: 'status',
    text: label == null ? '' : String(label),
  });
}

/** Build a clipboard button. The copied value is never interpreted as markup. */
export function copyButton(value, label = 'Copy') {
  const text = String(value ?? '');
  const button = el('button', {
    type: 'button',
    className: 'copy-button',
    'aria-label': `${label} to clipboard`,
    text: label,
  });
  button.addEventListener('click', async () => {
    const original = label;
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard access unavailable');
      await navigator.clipboard.writeText(text);
      button.textContent = 'Copied';
      button.dataset.copyState = 'success';
    } catch {
      button.textContent = 'Copy unavailable';
      button.dataset.copyState = 'error';
    }
    button.disabled = true;
    window.setTimeout(() => {
      button.textContent = original;
      button.disabled = false;
      delete button.dataset.copyState;
    }, 1600);
  });
  return button;
}
