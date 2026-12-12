(function () {
	'use strict';

	var i18n = window.accessproofWooI18n || {};

	var selectAll = document.querySelector('.apw-select-all');
	if (selectAll) {
		selectAll.addEventListener('change', function () {
			var boxes = document.querySelectorAll('.apw-drafts-form input[name="selected[]"]:not(:disabled)');
			boxes.forEach(function (box) {
				box.checked = selectAll.checked;
			});
		});
	}

	// Destructive-action confirmation (e.g. rotating the evidence-pack
	// link, which invalidates the old link everywhere it was shared).
	document.querySelectorAll('[data-apw-confirm]').forEach(function (button) {
		button.addEventListener('click', function (event) {
			if (!window.confirm(button.getAttribute('data-apw-confirm'))) {
				event.preventDefault();
			}
		});
	});

	var bulk = document.querySelector('.apw-bulk-approve');
	if (bulk) {
		bulk.addEventListener('click', function (event) {
			var checked = document.querySelectorAll('.apw-drafts-form input[name="selected[]"]:checked');
			if (checked.length === 0) {
				event.preventDefault();
				window.alert(i18n.selectOne || 'Tick at least one image to approve its draft alt text or mark it decorative.');
				return;
			}
			var message = (i18n.confirm || 'Write the approved alt text (or decorative marking) for %d image(s)? Existing alt text on those images will be replaced.')
				.replace('%d', String(checked.length));
			if (!window.confirm(message)) {
				event.preventDefault();
			}
		});
	}
})();
