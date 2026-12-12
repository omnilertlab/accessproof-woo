(function () {
	'use strict';

	var selectAll = document.querySelector('.apw-select-all');
	if (selectAll) {
		selectAll.addEventListener('change', function () {
			var boxes = document.querySelectorAll('.apw-drafts-form input[name="selected[]"]');
			boxes.forEach(function (box) {
				box.checked = selectAll.checked;
			});
		});
	}

	var bulk = document.querySelector('.apw-bulk-approve');
	if (bulk) {
		bulk.addEventListener('click', function (event) {
			var checked = document.querySelectorAll('.apw-drafts-form input[name="selected[]"]:checked');
			if (checked.length === 0) {
				event.preventDefault();
				window.alert('Tick at least one image to approve its draft alt text.');
				return;
			}
			if (!window.confirm('Write the draft alt text for ' + checked.length + ' image(s)? Existing alt text on those images will be replaced.')) {
				event.preventDefault();
			}
		});
	}
})();
