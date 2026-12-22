// Carry only a valid employee ID between the three account pages.
(() => {
    const employee = document.getElementById('employeeId');
    const links = document.querySelectorAll('a[data-account-link]');
    const pattern = /^wfq[0-9]{6}$/i;
    const incoming = new URLSearchParams(location.hash.slice(1)).get('employee_id');
    if (pattern.test(incoming)) employee.value = incoming.toLowerCase();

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
