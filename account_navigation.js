// Carry only a valid employee ID between the three account pages.
(() => {
    const employee = document.getElementById('employeeId');
    const links = document.querySelectorAll('a[data-account-link]');
    let pattern = /^[a-z0-9][a-z0-9_-]{0,19}$/i;
    window.validEmployeeAccount = value => pattern.test(value);
    fetch('/api/employee-rule', {cache:'no-store'}).then(res => res.json()).then(({prefix, digits}) => {
        if (!/^[a-z0-9_-]+$/i.test(prefix) || !Number.isInteger(digits)) return;
        pattern = new RegExp('^' + prefix + '[0-9]{' + digits + '}$','i');
        employee.maxLength = prefix.length + digits;
        employee.placeholder = '例如：' + prefix + '1'.padStart(digits, '0');
        const hint = document.getElementById('employeeHint');
        if (hint) hint.textContent = '格式：' + prefix + ' + ' + digits + ' 位数字';
        updateLinks();
    }).catch(() => {});
    const incoming = new URLSearchParams(location.hash.slice(1)).get('employee_id');
    if (incoming && pattern.test(incoming)) employee.value = incoming.toLowerCase();

    function updateLinks() {
        const id = employee.value.trim().toLowerCase();
        const hash = pattern.test(id) ? 'employee_id=' + id : '';
        for (const link of links) link.hash = hash;
    }
    updateLinks();
    employee.addEventListener('input', updateLinks);
    window.addEventListener('pageshow', updateLinks);

    // A history traversal can restore a whole form, including passwords shown as text.
    window.addEventListener('pagehide', () => {
        for (const field of document.querySelectorAll('input[type="password"], input[autocomplete$="-password"], #code')) {
            field.value = '';
        }
    });
})();
