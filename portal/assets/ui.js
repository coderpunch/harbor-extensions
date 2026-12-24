// SPDX-License-Identifier: Apache-2.0
export function el(tag, text = '', cls = '') {
    const node = document.createElement(tag);
    node.className = cls;
    node.textContent = text;
    return node;
}

export function action(label, callback, cls = '') {
    const node = el('button', label, cls);
    node.type = 'button';
    node.addEventListener('click', callback);
    return node;
}

export function input(parent, title, placeholder, maxLength, type = 'input') {
    const label = el('label', title);
    const node = el(type);
    node.placeholder = placeholder;
    node.maxLength = maxLength;
    node.autocomplete = 'off';
    node.spellcheck = false;
    label.append(node);
    parent.append(label);
    return node;
}

// Keep keyboard focus within the prompt and give Back the default focus.
export function review(box, title, explanation, proceed, warning = '') {
    const dialog = el('dialog', '', 'cp-dialog cp-confirm');
    dialog.setAttribute('aria-label', title);
    dialog.dataset.theme = box.closest('dialog').dataset.theme;
    dialog.append(el('h2', title), el('p', explanation));
    if (warning) dialog.append(el('p', warning));
    const buttons = el('div', '', 'cp-buttons');
    buttons.append(action('Back', () => dialog.close()), action('Confirm', () => {
        dialog.close();
        proceed();
    }, 'cp-primary'));
    dialog.append(buttons);
    dialog.addEventListener('close', () => dialog.remove(), {once:true});
    box.append(dialog);
    dialog.showModal();
}
