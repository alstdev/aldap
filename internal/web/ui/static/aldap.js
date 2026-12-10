// The one script of the web containers (SPEC §20.3). Every action works
// without it; it only adds comfort.
(function () {
  'use strict';

  // The language and theme menu closes on a click outside it and on Escape.
  var menus = document.querySelectorAll('details.menu');
  function closeMenus(except) {
    for (var i = 0; i < menus.length; i++) {
      if (menus[i] !== except) {
        menus[i].removeAttribute('open');
      }
    }
  }
  document.addEventListener('click', function (event) {
    var inside = event.target instanceof Element ? event.target.closest('details.menu') : null;
    closeMenus(inside);
  });
  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') {
      return;
    }
    for (var i = 0; i < menus.length; i++) {
      if (menus[i].hasAttribute('open')) {
        menus[i].removeAttribute('open');
        var summary = menus[i].querySelector('summary');
        if (summary) {
          summary.focus();
        }
      }
    }
  });

  // A created code is copied with one click where the browser allows it.
  var copies = document.querySelectorAll('[data-copy]');
  function copy(event) {
    var button = event.currentTarget;
    var source = document.getElementById(button.getAttribute('data-copy'));
    if (!source) {
      return;
    }
    navigator.clipboard.writeText(source.textContent).then(function () {
      button.textContent = button.getAttribute('data-copied');
    });
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    for (var j = 0; j < copies.length; j++) {
      copies[j].hidden = false;
      copies[j].addEventListener('click', copy);
    }
  }
})();
