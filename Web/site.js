// Asset Audit web site: submit filter forms when a choice changes, confirm before removing access,
// and Device Edit on the Asset Inventory page (pen -> text boxes -> save; bin -> confirm -> delete).
document.addEventListener('change', function (e) {
    if (e.target.classList && e.target.classList.contains('auto') && e.target.form) e.target.form.submit();
});

var editingRow = null;
var fieldNames = { Manufacturer: 'make', Model: 'model', SerialNumber: 'serial number', BiosVersion: 'firmware / BIOS', AssetTag: 'asset tag' };

function startEdit(tr) {
    if (editingRow) stopEdit(editingRow);
    var form = document.getElementById('fedit');
    if (!form) return;
    form.elements['id'].value = tr.getAttribute('data-id');
    var device = tr.querySelector('td b').textContent.trim();
    var first = null;
    var cells = tr.querySelectorAll('td[data-f]');
    for (var i = 0; i < cells.length; i++) {
        var td = cells[i];
        var f = td.getAttribute('data-f');
        var input = document.createElement('input');
        input.type = 'text';
        input.className = 'edit';
        input.name = f;
        input.value = td.getAttribute('data-v') || '';
        input.maxLength = parseInt(td.getAttribute('data-max') || '255', 10);
        input.setAttribute('form', 'fedit');
        input.setAttribute('aria-label', device + ' ' + (fieldNames[f] || f));
        if (td.getAttribute('data-ph')) input.placeholder = td.getAttribute('data-ph');
        td.querySelector('.v').hidden = true;
        td.insertBefore(input, td.firstChild);
        if (!first) first = input;
    }
    tr.querySelector('.pen').hidden = true;
    tr.querySelector('.save').hidden = false;
    tr.querySelector('.cancel').hidden = false;
    tr.classList.add('editing');
    editingRow = tr;
    if (first) first.focus();
}

function stopEdit(tr) {
    var inputs = tr.querySelectorAll('input.edit');
    for (var i = 0; i < inputs.length; i++) {
        inputs[i].parentNode.querySelector('.v').hidden = false;
        inputs[i].parentNode.removeChild(inputs[i]);
    }
    tr.querySelector('.pen').hidden = false;
    tr.querySelector('.save').hidden = true;
    tr.querySelector('.cancel').hidden = true;
    tr.classList.remove('editing');
    if (editingRow === tr) editingRow = null;
}

document.addEventListener('click', function (e) {
    if (!e.target.closest) return;
    var b = e.target.closest('.confirm');
    if (b && !window.confirm(b.getAttribute('data-confirm') || 'Are you sure?')) { e.preventDefault(); return; }
    var pen = e.target.closest('button.pen');
    if (pen) { startEdit(pen.closest('tr')); return; }
    var cancel = e.target.closest('button.cancel');
    if (cancel) { var tr = cancel.closest('tr'); stopEdit(tr); tr.querySelector('.pen').focus(); }
});

document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && editingRow) { var tr = editingRow; stopEdit(tr); tr.querySelector('.pen').focus(); }
});

// Stop a second click on Save or Delete sending the form twice
document.addEventListener('submit', function (e) {
    if (e.target.id !== 'fedit' && e.target.id !== 'fdel') return;
    if (e.target.getAttribute('data-sent')) { e.preventDefault(); return; }
    e.target.setAttribute('data-sent', '1');
});
