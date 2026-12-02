    // Flash toast: auto-dismiss + click-to-dismiss.
    (function () {
      const flash = document.querySelector('[data-flash]');
      if (!flash) return;
      let dismissed = false;
      const dismiss = () => {
        if (dismissed) return;
        dismissed = true;
        flash.classList.add('is-leaving');
        const cleanup = () => flash.remove();
        flash.addEventListener('animationend', cleanup, { once: true });
        // Fallback in case the animation is suppressed (reduced-motion, etc.).
        setTimeout(cleanup, 400);
      };
      const closeBtn = flash.querySelector('.flash-close');
      if (closeBtn) closeBtn.addEventListener('click', dismiss);
	  if (document.body.dataset.flashError !== 'true') setTimeout(dismiss, 4000);
    })();

    async function writeClipboard(text) {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return;
      }

      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.top = '-1000px';
      textarea.style.left = '-1000px';
      document.body.appendChild(textarea);
      textarea.select();
      try {
        if (!document.execCommand('copy')) {
          throw new Error('copy failed');
        }
      } finally {
        textarea.remove();
      }
    }

    function bindCopyButtons(root) {
      const scope = root || document;
      const copyStatus = document.querySelector('[data-copy-status]');
      for (const button of scope.querySelectorAll('[data-copy-button]')) {
        if (button.dataset.copyBound === 'true') continue;
        button.dataset.copyBound = 'true';
        button.addEventListener('click', async function () {
          let text = button.dataset.copyValue || '';
          if (!text && button.hasAttribute('data-copy-target-next')) {
            const head = button.closest('.payload-head');
            const target = head ? head.nextElementSibling : button.nextElementSibling;
            text = target ? target.textContent.trim() : '';
          }
          if (!text) {
            const field = button.closest('.copy-field');
            const value = field ? field.querySelector('.v') : null;
            text = value ? value.innerText.trim() : '';
          }
          if (!text) return;

          const originalTitle = button.getAttribute('title') || 'Copy';
          const originalHTML = button.innerHTML;
          const isInlineText = button.classList.contains('copy-btn-inline');
          try {
            await writeClipboard(text);
            button.classList.add('is-copied');
            button.setAttribute('title', 'Copied');
            button.setAttribute('aria-label', 'Copied');
            if (isInlineText) button.textContent = 'Copied';
            if (copyStatus) copyStatus.textContent = 'Copied to clipboard';
            setTimeout(function () {
              button.classList.remove('is-copied');
              button.setAttribute('title', originalTitle);
              button.setAttribute('aria-label', originalTitle);
              if (isInlineText) button.innerHTML = originalHTML;
            }, 1500);
          } catch (err) {
            button.setAttribute('title', 'Copy failed');
            if (copyStatus) copyStatus.textContent = 'Copy failed';
            setTimeout(function () {
              button.setAttribute('title', originalTitle);
            }, 1500);
          }
        });
      }
    }
    window.scimtestBindCopyButtons = bindCopyButtons;
    bindCopyButtons(document);

	for (const button of document.querySelectorAll('[data-secret-toggle]')) {
	  button.addEventListener('click', function () {
		const field = button.closest('.field');
		const input = field ? field.querySelector('[data-secret-input]') : null;
		if (!input) return;
		const showing = input.type === 'text';
		input.type = showing ? 'password' : 'text';
		button.textContent = showing ? 'Show' : 'Hide';
	  });
	}

	for (const button of document.querySelectorAll('[data-secret-reveal]')) {
	  button.addEventListener('click', function () {
		const field = button.closest('.copy-field');
		const display = field ? field.querySelector('[data-secret-display]') : null;
		if (!display) return;
		const revealed = display.dataset.revealed === 'true';
		display.dataset.revealed = revealed ? 'false' : 'true';
		display.textContent = revealed ? (display.dataset.secretMasked || '') : (display.dataset.secretValue || '');
		button.textContent = revealed ? 'Reveal' : 'Hide';
		button.setAttribute('aria-label', revealed ? 'Reveal client secret' : 'Hide client secret');
	  });
	}

	const testSCIMButton = document.querySelector('[data-test-scim]');
	if (testSCIMButton) {
	  testSCIMButton.addEventListener('click', async function () {
		const form = testSCIMButton.closest('form');
		const status = form ? form.querySelector('[data-test-scim-status]') : null;
		const capsSummary = form ? form.querySelector('[data-scim-capabilities-summary]') : null;
		if (!form || !status) return;
		testSCIMButton.disabled = true;
		status.textContent = 'Testing connection…';
		try {
		  const response = await fetch('/apps/test-scim?capabilities=1', {
			method: 'POST',
			body: new FormData(form),
			headers: { 'Accept': 'application/json', 'X-Requested-With': 'fetch' }
		  });
		  const result = await response.json();
		  if (!response.ok) throw new Error(result.error || 'Connection test failed');
		  status.textContent = result.message;
		  if (capsSummary && result.capabilities_summary) capsSummary.textContent = result.capabilities_summary;
		} catch (err) {
		  status.textContent = err.message;
		} finally {
		  testSCIMButton.disabled = false;
		}
	  });
	}

	const memberPicker = document.querySelector('[data-member-picker]');
	if (memberPicker) {
	  const search = memberPicker.querySelector('[data-member-search]');
	  const options = Array.from(memberPicker.querySelectorAll('[data-member-option]'));
	  const status = memberPicker.querySelector('[data-member-status]');
	  const empty = memberPicker.querySelector('[data-member-empty]');
	  const more = memberPicker.querySelector('[data-member-more]');
	  const pageSize = 50;
	  let visibleLimit = pageSize;

	  function updateMemberPicker() {
		const query = (search.value || '').trim().toLocaleLowerCase();
		const matches = options.filter(option => (option.dataset.memberTerms || '').toLocaleLowerCase().includes(query));
		const matchSet = new Set(matches);
		let shown = 0;
		for (const option of options) {
		  const matchesSearch = matchSet.has(option);
		  const checked = option.querySelector('input').checked;
		  const visible = matchesSearch && (shown < visibleLimit || (query === '' && checked));
		  option.classList.toggle('is-hidden', !visible);
		  if (visible) shown++;
		}
		const selected = options.filter(option => option.querySelector('input').checked).length;
		status.textContent = 'Showing ' + String(shown) + ' of ' + String(matches.length) + ' · ' + String(selected) + ' selected';
		empty.classList.toggle('is-hidden', matches.length !== 0);
		more.classList.toggle('is-hidden', shown >= matches.length);
	  }

	  search.addEventListener('input', function () {
		visibleLimit = pageSize;
		updateMemberPicker();
	  });
	  memberPicker.addEventListener('change', updateMemberPicker);
	  more.addEventListener('click', function () {
		visibleLimit += pageSize;
		updateMemberPicker();
	  });
	  updateMemberPicker();
	}

    const overlays = Array.from(document.querySelectorAll('[data-overlay]'));
	const activeOverlay = overlays[overlays.length - 1];
	const formError = document.querySelector('[data-form-error]');
	if (activeOverlay && formError && !activeOverlay.contains(formError)) {
	  const modalBody = activeOverlay.querySelector('.modal-body');
	  if (modalBody) modalBody.prepend(formError);
	}

    const focusableSelectors = [
      'button:not([disabled])',
      '[href]',
      'input:not([type="hidden"]):not([disabled])',
      'select:not([disabled])',
      'textarea:not([disabled])',
      '[tabindex]:not([tabindex="-1"])'
    ].join(',');

    function visibleFocusables(container) {
      if (!container) return [];
      return Array.from(container.querySelectorAll(focusableSelectors)).filter(function (el) {
        return el.offsetParent !== null && !el.closest('.is-hidden, [aria-hidden="true"]');
      });
    }

    function trapTabKey(container, event) {
      if (event.key !== 'Tab') return;
      const items = visibleFocusables(container);
      if (items.length === 0) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && (document.activeElement === first || !container.contains(document.activeElement))) {
        event.preventDefault();
        last.focus();
        return;
      }
      if (!event.shiftKey && (document.activeElement === last || !container.contains(document.activeElement))) {
        event.preventDefault();
        first.focus();
      }
    }

    // Esc and backdrop clicks discard the modal; ask first once the user
    // has typed into it. Explicit Cancel/Close links stay unguarded.
    let overlayFormDirty = Boolean(activeOverlay && formError);
    if (activeOverlay) {
      activeOverlay.addEventListener('input', function (event) {
        if (event.target.closest('form')) overlayFormDirty = true;
      });
    }

    function closeActiveOverlay() {
      if (!activeOverlay) return;
      const closeLink = activeOverlay.querySelector('a[href]');
      if (!closeLink) return;
      if (overlayFormDirty) {
        openConfirmation('Discard unsaved changes?', function () {
          window.location.href = closeLink.href;
        });
        return;
      }
      window.location.href = closeLink.href;
    }

    if (activeOverlay) {
      const modal = activeOverlay.querySelector('[role="dialog"]');
	  for (const region of document.querySelectorAll('.topbar, .app, .footer')) {
		region.setAttribute('inert', '');
		region.setAttribute('aria-hidden', 'true');
      }

	  const preferredFocus = activeOverlay.querySelector('[data-autofocus]:not([disabled])');
      const focusables = visibleFocusables(activeOverlay);
      const initialFocus = formError || preferredFocus || focusables[0] || modal;
      if (initialFocus) {
        initialFocus.focus();
      }

      activeOverlay.addEventListener('keydown', function (event) {
        trapTabKey(activeOverlay, event);
      });

      // Click on the backdrop (not on the modal itself) closes the overlay.
      // Track mousedown so a drag starting inside the modal that releases on
      // the backdrop (e.g. text-selection overshoot) does not trigger close.
      let mouseDownOnBackdrop = false;
      activeOverlay.addEventListener('mousedown', function (event) {
        mouseDownOnBackdrop = event.target === activeOverlay;
      });
      activeOverlay.addEventListener('mouseup', function (event) {
        if (mouseDownOnBackdrop && event.target === activeOverlay) {
          closeActiveOverlay();
        }
        mouseDownOnBackdrop = false;
      });
    } else if (formError) {
      formError.focus();
    } else {
      const workspaceAutoFocus = document.querySelector('.workspace-panel [data-autofocus]:not([disabled])');
      if (workspaceAutoFocus) workspaceAutoFocus.focus();
    }

    document.addEventListener('click', function (event) {
      const openUpdate = document.querySelector('.update-control[open]');
      if (openUpdate && !openUpdate.contains(event.target)) {
        openUpdate.open = false;
      }
    });

    const environmentForm = document.querySelector('[data-environment-form]');
	const setupTabs = document.querySelectorAll('[data-setup-tab]');
	const setupPanels = document.querySelectorAll('[data-setup-panel]');
	const setupSection = document.querySelector('[data-setup-section]');
	const setupPrevious = document.querySelector('[data-setup-previous]');
	const setupNext = document.querySelector('[data-setup-next]');
	const setupSave = document.querySelector('[data-setup-save]');
	const setupContent = document.querySelector('[data-setup-content]');
	const setupReview = document.querySelector('[data-setup-panel="review"]');
	const setupSteps = ['overview', 'oidc', 'saml', 'scim', 'review'];

	function setupFieldValue(name) {
	  if (!environmentForm) return '';
	  const field = environmentForm.elements.namedItem(name);
	  return field && 'value' in field ? String(field.value).trim() : '';
	}

	function setupFieldChecked(name) {
	  if (!environmentForm) return false;
	  const field = environmentForm.elements.namedItem(name);
	  return Boolean(field && 'checked' in field && field.checked);
	}

	function setupHTTPURLValid(value) {
	  try {
		const url = new URL(value);
		return (url.protocol === 'http:' || url.protocol === 'https:') && Boolean(url.host) && !url.hash;
	  } catch (_error) {
		return false;
	  }
	}

	function setupHTTPBaseURLValid(value) {
	  if (!setupHTTPURLValid(value)) return false;
	  const url = new URL(value);
	  return !url.username && !url.password && !url.search;
	}

	function setupMappingError(fields, reserved, label) {
	  const seen = new Set(reserved);
	  for (const field of fields) {
		const value = setupFieldValue(field);
		if (!value) return {message: label + ' names are required.', field: field};
		if (seen.has(value)) return {message: label + ' names must be unique and cannot use reserved names.', field: field};
		seen.add(value);
	  }
	  return null;
	}

	function environmentSetupState() {
	  if (!setupFieldValue('name')) return {error: 'Enter an environment name.', field: 'name'};
	  if (!setupFieldValue('slug')) return {error: 'Enter an endpoint name.', field: 'slug'};
	  return {error: ''};
	}

	function oidcSetupState() {
	  if (!setupFieldChecked('oidc_enabled')) return {enabled: false, started: false, configured: false, detail: 'Not included', error: ''};
	  const clientID = setupFieldValue('oidc_client_id');
	  const redirects = setupFieldValue('oidc_redirect_uris')
		.split(/\r?\n/)
		.map(function (value) { return value.trim(); })
		.filter(Boolean);
	  const allowAny = setupFieldChecked('allow_any_oidc_redirect') || setupFieldValue('allow_any_oidc_redirect') === 'on';
	  if (!clientID) return {enabled: true, started: true, configured: false, detail: 'Client ID is missing', error: 'Enter a client ID to finish OIDC setup.', field: 'oidc_client_id'};
	  if (redirects.some(function (value) { return !setupHTTPURLValid(value); })) return {enabled: true, started: true, configured: false, detail: 'A redirect URI is invalid', error: 'Redirect URIs must be absolute HTTP(S) URLs without fragments.', field: 'oidc_redirect_uris'};
	  if (!allowAny && !redirects.length) return {enabled: true, started: true, configured: false, detail: 'Redirect URI is missing', error: 'Enter at least one redirect URI or allow arbitrary redirect URIs.', field: 'oidc_redirect_uris'};
	  const mappingError = setupMappingError(
		['oidc_claim_name', 'oidc_claim_given_name', 'oidc_claim_family_name', 'oidc_claim_username', 'oidc_claim_email', 'oidc_claim_groups'],
		['sub', 'iss', 'aud', 'iat', 'exp', 'nonce', 'email_verified'],
		'OIDC claim'
	  );
	  if (mappingError) return {enabled: true, started: true, configured: false, detail: 'Claim mappings are invalid', error: mappingError.message, field: mappingError.field};
	  const detail = allowAny && !redirects.length ? 'Any redirect URI allowed' : redirects.length + (redirects.length === 1 ? ' redirect URI' : ' redirect URIs');
	  return {enabled: true, started: true, configured: true, detail: detail, error: ''};
	}

	function samlSetupState() {
	  if (!setupFieldChecked('saml_enabled')) return {enabled: false, started: false, configured: false, detail: 'Not included', error: ''};
	  const acsURL = setupFieldValue('saml_acs_url');
	  if (!acsURL) return {enabled: true, started: true, configured: false, detail: 'ACS URL is missing', error: 'Enter an ACS URL to finish SAML setup.', field: 'saml_acs_url'};
	  if (!setupHTTPURLValid(acsURL)) return {enabled: true, started: true, configured: false, detail: 'ACS URL is invalid', error: 'The ACS URL must be an absolute HTTP(S) URL without a fragment.', field: 'saml_acs_url'};
	  const requestCertificate = setupFieldValue('saml_request_certificate_pem');
	  if (requestCertificate && (!requestCertificate.startsWith('-----BEGIN CERTIFICATE-----') || !requestCertificate.endsWith('-----END CERTIFICATE-----'))) return {enabled: true, started: true, configured: false, detail: 'Request certificate is invalid', error: 'The request-signing certificate must be one complete X.509 CERTIFICATE PEM block.', field: 'saml_request_certificate_pem'};
	  const encryptionCertificate = setupFieldValue('saml_encryption_certificate_pem');
	  if (encryptionCertificate && (!encryptionCertificate.startsWith('-----BEGIN CERTIFICATE-----') || !encryptionCertificate.endsWith('-----END CERTIFICATE-----'))) return {enabled: true, started: true, configured: false, detail: 'Encryption certificate is invalid', error: 'The encryption certificate must be one complete X.509 CERTIFICATE PEM block.', field: 'saml_encryption_certificate_pem'};
	  const mappingError = setupMappingError(
		['saml_attribute_given_name', 'saml_attribute_family_name', 'saml_attribute_username', 'saml_email_attribute_name', 'saml_attribute_groups'],
		[],
		'SAML attribute'
	  );
	  if (mappingError) return {enabled: true, started: true, configured: false, detail: 'Attribute mappings are invalid', error: mappingError.message, field: mappingError.field};
	  return {enabled: true, started: true, configured: true, detail: requestCertificate ? 'Signed requests required' : acsURL, error: ''};
	}

	function scimSetupState() {
	  if (!setupFieldChecked('scim_enabled')) return {enabled: false, started: false, configured: false, detail: 'Not included', error: ''};
	  const baseURL = setupFieldValue('scim_base_url');
	  const token = setupFieldValue('scim_bearer_token');
	  if (!baseURL) return {enabled: true, started: true, configured: false, detail: 'Base URL is missing', error: 'Enter a SCIM base URL.', field: 'scim_base_url'};
	  if (!setupHTTPBaseURLValid(baseURL)) return {enabled: true, started: true, configured: false, detail: 'Base URL is invalid', error: 'The SCIM base URL must be an absolute HTTP(S) URL without credentials, a query, or a fragment.', field: 'scim_base_url'};
	  if (!token && setupReview.dataset.scimToken !== 'true') return {enabled: true, started: true, configured: false, detail: 'Bearer token is missing', error: 'Enter a SCIM bearer token.', field: 'scim_bearer_token'};
	  return {enabled: true, started: true, configured: true, detail: baseURL, error: ''};
	}

	function protocolSetupStates() {
	  return {oidc: oidcSetupState(), saml: samlSetupState(), scim: scimSetupState()};
	}

	function setupStatusLabel(state) {
	  if (!state.enabled) return 'Disabled';
	  return state.configured ? 'Configured' : 'Incomplete';
	}

	function updateProtocolEnabledState() {
	  for (const protocol of ['oidc', 'saml', 'scim']) {
		const enabled = setupFieldChecked(protocol + '_enabled');
		const fields = document.querySelector('[data-protocol-fields="' + protocol + '"]');
		const label = document.querySelector('[data-protocol-toggle-label="' + protocol + '"]');
		if (fields) fields.disabled = !enabled;
		if (label) label.textContent = enabled ? 'Enabled' : 'Disabled';
	  }
	}

	function updateProtocolStatus(protocol, state) {
	  const label = setupStatusLabel(state);
	  const tabStatus = document.querySelector('[data-setup-tab-status="' + protocol + '"]');
	  if (tabStatus) {
		tabStatus.classList.remove('setup-check', 'setup-warning');
		if (state.configured) tabStatus.classList.add('setup-check');
		if (state.started && !state.configured) tabStatus.classList.add('setup-warning');
		tabStatus.textContent = state.configured ? '✓' : state.started ? '!' : '';
		tabStatus.setAttribute('aria-label', label);
	  }
	  const panelStatus = document.querySelector('[data-setup-panel-status="' + protocol + '"]');
	  if (panelStatus) {
		panelStatus.classList.toggle('is-hidden', !state.enabled);
		panelStatus.classList.remove('configured', 'incomplete', 'not-set-up');
		panelStatus.classList.add(state.configured ? 'configured' : state.started ? 'incomplete' : 'not-set-up');
		panelStatus.textContent = (state.configured ? '✓ ' : '') + label;
	  }
	}

	function setReviewStatus(protocol, state) {
	  if (!setupReview) return;
	  const status = setupReview.querySelector('[data-review-status="' + protocol + '"]');
	  const detailElement = setupReview.querySelector('[data-review-detail="' + protocol + '"]');
	  if (!status || !detailElement) return;
	  status.classList.remove('configured', 'incomplete', 'not-set-up');
	  status.classList.add(state.configured ? 'configured' : state.started ? 'incomplete' : 'not-set-up');
	  status.textContent = setupStatusLabel(state);
	  detailElement.textContent = state.detail;
	}

	function updateSetupReview(states) {
	  if (!environmentForm || !setupReview) return;
	  const reviewName = setupReview.querySelector('[data-review-name]');
	  const reviewSlug = setupReview.querySelector('[data-review-slug]');
	  if (reviewName) reviewName.textContent = setupFieldValue('name') || 'Not named';
	  if (reviewSlug) reviewSlug.textContent = setupFieldValue('slug') || 'Not set';
	  for (const protocol of ['oidc', 'saml', 'scim']) setReviewStatus(protocol, states[protocol]);
	}

	function updateSetupState() {
	  if (!environmentForm || !setupReview) return null;
	  updateProtocolEnabledState();
	  const states = protocolSetupStates();
	  for (const protocol of ['oidc', 'saml', 'scim']) updateProtocolStatus(protocol, states[protocol]);
	  if (setupSection && setupSection.value === 'review') updateSetupReview(states);
	  return states;
	}

	function updateOIDCSetupURLs() {
	  const oidcPanel = document.querySelector('[data-setup-panel="oidc"]');
	  if (!oidcPanel) return;
	  const baseURL = String(oidcPanel.dataset.oidcBaseUrl || '').replace(/\/+$/, '');
	  const slug = setupFieldValue('slug');
	  const issuer = baseURL && slug ? baseURL + '/oidc/' + encodeURIComponent(slug) : '';
	  const paths = {
		issuer: '',
		discovery: '/.well-known/openid-configuration',
		authorize: '/authorize',
		token: '/token',
		jwks: '/jwks'
	  };
	  for (const value of oidcPanel.querySelectorAll('[data-oidc-setup-url]')) {
		const kind = value.dataset.oidcSetupUrl;
		const url = issuer && kind in paths ? issuer + paths[kind] : '';
		value.textContent = url || 'Enter an endpoint name to generate this URL';
		value.title = url;
		const copyButton = oidcPanel.querySelector('[data-oidc-copy-url="' + kind + '"]');
		if (copyButton) copyButton.disabled = !url;
	  }
	  // The server defaults an empty client ID to the slug on save; show
	  // that default where the value will appear.
	  const clientID = environmentForm ? environmentForm.querySelector('[name="oidc_client_id"]') : null;
	  if (clientID) clientID.placeholder = slug || '';
	}

	function updateSAMLSetupURLs() {
	  const samlPanel = document.querySelector('[data-setup-panel="saml"]');
	  if (!samlPanel) return;
	  const baseURL = String(samlPanel.dataset.samlBaseUrl || '').replace(/\/+$/, '');
	  const slug = setupFieldValue('slug');
	  for (const value of samlPanel.querySelectorAll('[data-saml-setup-url]')) {
		const kind = value.dataset.samlSetupUrl;
		const url = baseURL && slug ? baseURL + '/saml/' + encodeURIComponent(slug) + '/' + kind : '';
		value.textContent = url || 'Enter an endpoint name to generate this URL';
		value.title = url;
		const copyButton = samlPanel.querySelector('[data-saml-copy-url="' + kind + '"]');
		if (copyButton) copyButton.disabled = !url;
	  }
	}

	function updateSetupActions(section) {
	  const index = setupSteps.indexOf(section);
	  if (setupPrevious) setupPrevious.classList.toggle('is-hidden', index <= 0);
	  if (setupNext) setupNext.classList.toggle('is-hidden', index < 0 || index >= setupSteps.length - 1);
	}

	function setupSectionState(section, states) {
	  if (section === 'overview') return environmentSetupState();
	  return states && states[section] ? states[section] : {error: ''};
	}

	function renderSetupValidation(section, state, force) {
	  const validation = document.querySelector('[data-setup-validation="' + section + '"]');
	  if (!validation || !force && validation.dataset.active !== 'true') return;
	  if (!state.error) {
		validation.textContent = '';
		validation.classList.add('is-hidden');
		delete validation.dataset.active;
		return;
	  }
	  validation.textContent = state.error;
	  validation.classList.remove('is-hidden');
	  validation.dataset.active = 'true';
	}

	function focusSetupStateField(state) {
	  const field = state.field ? environmentForm.querySelector('[name="' + state.field + '"]') : null;
	  if (!field) return;
	  const details = field.closest('details');
	  if (details) details.open = true;
	  field.focus();
	}

	function validateSetupSection(section) {
	  const states = updateSetupState();
	  const state = setupSectionState(section, states);
	  renderSetupValidation(section, state, true);
	  if (!state.error) return true;
	  focusSetupStateField(state);
	  return false;
	}

	function validateAllSetupSections() {
	  const states = updateSetupState();
	  for (const section of ['overview', 'oidc', 'saml', 'scim']) {
		const state = setupSectionState(section, states);
		if (!state.error) continue;
		showSetupSection(section, true);
		renderSetupValidation(section, state, true);
		focusSetupStateField(state);
		return false;
	  }
	  return true;
	}

	function showSetupSection(section, focusTab) {
	  if (!setupTabs.length || !setupPanels.length || !setupSteps.includes(section)) return;
	  for (const tab of setupTabs) {
		const active = tab.dataset.setupTab === section;
		tab.classList.toggle('active', active);
		tab.setAttribute('aria-selected', active ? 'true' : 'false');
	  }
	  for (const panel of setupPanels) {
		const active = panel.dataset.setupPanel === section;
		panel.classList.toggle('active', active);
		panel.setAttribute('aria-hidden', active ? 'false' : 'true');
	  }
	  if (setupSection) setupSection.value = section;
	  updateSetupState();
	  updateSetupActions(section);
	  if (setupContent) setupContent.scrollTop = 0;
	  if (focusTab) {
		const activeTab = document.querySelector('[data-setup-tab].active');
		if (activeTab) activeTab.focus();
	  }
	}

	function moveSetupSection(direction) {
	  const current = setupSection ? setupSection.value : 'overview';
	  if (direction > 0 && !validateSetupSection(current)) return;
	  const index = setupSteps.indexOf(current);
	  const nextIndex = Math.min(Math.max(index + direction, 0), setupSteps.length - 1);
	  showSetupSection(setupSteps[nextIndex], true);
	}

	for (const tab of setupTabs) {
	  tab.addEventListener('click', function () {
		showSetupSection(tab.dataset.setupTab, false);
	  });
	}
	for (const button of document.querySelectorAll('[data-setup-open]')) {
	  button.addEventListener('click', function () {
		showSetupSection(button.dataset.setupOpen, true);
	  });
	}
	if (setupPrevious) setupPrevious.addEventListener('click', function () { moveSetupSection(-1); });
	if (setupNext) setupNext.addEventListener('click', function () { moveSetupSection(1); });

    if (environmentForm && !environmentForm.elements.id.value) {
      const environmentName = environmentForm.querySelector('[data-environment-name]');
      const environmentSlug = environmentForm.querySelector('[data-environment-slug]');
      let slugIsAutomatic = environmentSlug && environmentSlug.value.trim() === '';

      function slugifyEnvironmentName(name) {
        return name.toLowerCase().trim()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-+|-+$/g, '');
      }

      function syncEnvironmentSlug() {
        if (!slugIsAutomatic || !environmentName || !environmentSlug) return;
        environmentSlug.value = slugifyEnvironmentName(environmentName.value);
      }

      if (environmentName && environmentSlug) {
        environmentName.addEventListener('input', syncEnvironmentSlug);
        environmentSlug.addEventListener('input', function () {
          slugIsAutomatic = environmentSlug.value.trim() === '';
          syncEnvironmentSlug();
        });
        syncEnvironmentSlug();
      }
    }

	if (environmentForm) {
	  function updatePersonaFields() {
		const personaSelect = environmentForm.querySelector('[data-persona-select]');
		const entraOnly = environmentForm.querySelector('[data-persona-entra-only]');
		if (personaSelect && entraOnly) {
		  entraOnly.classList.toggle('is-hidden', personaSelect.value !== 'entra');
		}
	  }
	  function refreshSetupValidation() {
		const states = updateSetupState();
		const section = setupSection ? setupSection.value : 'overview';
		renderSetupValidation(section, setupSectionState(section, states), false);
	  }
	  environmentForm.addEventListener('input', function () {
		updateSAMLSetupURLs();
		updateOIDCSetupURLs();
		refreshSetupValidation();
	  });
	  environmentForm.addEventListener('change', function () {
		updatePersonaFields();
		refreshSetupValidation();
	  });
	  environmentForm.addEventListener('submit', function (event) {
		const submitter = event.submitter;
		if (submitter && (submitter.name === 'remove_protocol' || submitter.hasAttribute('formaction'))) return;
		if (!validateAllSetupSections()) event.preventDefault();
	  });
	  updatePersonaFields();
	  updateSetupState();
	  updateSAMLSetupURLs();
	  updateOIDCSetupURLs();
	  updateSetupActions(setupSection ? setupSection.value : 'overview');
	}

	function setEnvironmentDetails(summary, open) {
	  const disclosure = summary.querySelector('[data-environment-disclosure]');
	  if (!disclosure) return;
	  const details = document.getElementById(disclosure.getAttribute('aria-controls'));
	  if (!details) return;
	  const name = disclosure.dataset.environmentName || 'environment';
	  summary.classList.toggle('is-open', open);
	  details.classList.toggle('is-open', open);
	  disclosure.setAttribute('aria-expanded', open ? 'true' : 'false');
	  disclosure.setAttribute('aria-label', (open ? 'Hide' : 'Show') + ' options for ' + name);
	  details.setAttribute('aria-hidden', open ? 'false' : 'true');
	  if (open) {
		details.removeAttribute('inert');
		return;
	  }
	  details.setAttribute('inert', '');
	}

	document.addEventListener('click', function (event) {
	  const disclosure = event.target.closest('[data-environment-disclosure]');
	  if (disclosure) {
		const summary = disclosure.closest('[data-environment-summary]');
		if (summary) setEnvironmentDetails(summary, disclosure.getAttribute('aria-expanded') !== 'true');
		return;
	  }

	  const summary = event.target.closest('[data-environment-summary]');
	  if (!summary || event.target.closest('a, button, form, input, select, textarea')) return;
	  const summaryDisclosure = summary.querySelector('[data-environment-disclosure]');
	  if (summaryDisclosure) setEnvironmentDetails(summary, summaryDisclosure.getAttribute('aria-expanded') !== 'true');
	});

    function listURLFromForm(form) {
      const url = new URL(form.action, window.location.href);
      const data = new FormData(form);
      for (const [key, value] of data.entries()) {
        if (String(value).trim() === '') {
          url.searchParams.delete(key);
          continue;
        }
        url.searchParams.set(key, value);
      }
      url.searchParams.delete('page');
      return url;
    }

    function cleanListURL(url) {
      const clean = new URL(url.href);
      clean.searchParams.delete('partial');
      return clean;
    }

    let listUpdateID = 0;
    async function replaceListCard(url) {
      const card = document.querySelector('[data-list-card]');
      if (!card) return;

      const updateID = ++listUpdateID;
      const active = document.activeElement;
      const restoreSearchFocus = active && active.matches('[data-list-search]');
      const selectionStart = restoreSearchFocus ? active.selectionStart : null;
      const selectionEnd = restoreSearchFocus ? active.selectionEnd : null;
      const partialURL = new URL(url.href);
      partialURL.searchParams.set('partial', 'list');
      try {
        const response = await fetch(partialURL, {
          headers: { 'X-Requested-With': 'fetch' }
        });
        if (!response.ok) {
          throw new Error('list update failed: ' + response.status);
        }
        const html = await response.text();
        if (updateID !== listUpdateID) return;
        card.outerHTML = html;
        updateBulkSelection(document.querySelector('[data-list-card]'));
        if (restoreSearchFocus) {
          const nextSearch = document.querySelector('[data-list-search]');
          if (nextSearch) {
            nextSearch.focus();
            nextSearch.setSelectionRange(selectionStart, selectionEnd);
          }
        }
        window.history.replaceState(null, '', cleanListURL(url));
      } catch (err) {
        console.error(err);
        window.location.href = cleanListURL(url).href;
      }
    }

    let listSearchTimer = null;
    document.addEventListener('input', function (event) {
      if (!event.target.matches('[data-list-search]')) return;
      clearTimeout(listSearchTimer);
      listSearchTimer = setTimeout(function () {
        replaceListCard(listURLFromForm(event.target.form));
      }, 250);
    });

    document.addEventListener('submit', function (event) {
      const form = event.target.closest('[data-list-search-form]');
      if (!form) return;
      event.preventDefault();
      replaceListCard(listURLFromForm(form));
    });

    document.addEventListener('click', function (event) {
      const link = event.target.closest('[data-list-link]');
      if (!link) return;
      event.preventDefault();
      if (link.getAttribute('aria-disabled') === 'true') return;
      replaceListCard(new URL(link.href, window.location.href));
    });

    const confirmationOverlay = document.querySelector('[data-confirm-overlay]');
    const confirmationMessage = confirmationOverlay ? confirmationOverlay.querySelector('[data-confirm-message]') : null;
    const confirmationCancel = confirmationOverlay ? confirmationOverlay.querySelector('[data-confirm-cancel]') : null;
    const confirmationAccept = confirmationOverlay ? confirmationOverlay.querySelector('[data-confirm-accept]') : null;
    const confirmedForms = new WeakSet();
    let confirmationAction = null;
    let confirmationTrigger = null;
    let confirmationInertRegions = [];

    function closeConfirmation() {
      if (!confirmationOverlay) return;
      confirmationOverlay.classList.add('is-hidden');
      confirmationOverlay.setAttribute('aria-hidden', 'true');
      for (const region of confirmationInertRegions) region.removeAttribute('inert');
      confirmationInertRegions = [];
      confirmationAction = null;
      if (confirmationTrigger && confirmationTrigger.isConnected) confirmationTrigger.focus();
      confirmationTrigger = null;
    }

    function openConfirmation(message, action) {
      if (!confirmationOverlay || !confirmationMessage || !confirmationAccept) return;
      confirmationAction = action;
      confirmationTrigger = document.activeElement;
      confirmationMessage.textContent = message;
      confirmationOverlay.classList.remove('is-hidden');
      confirmationOverlay.setAttribute('aria-hidden', 'false');
      confirmationInertRegions = Array.from(document.querySelectorAll('.topbar, .app, .footer, [data-overlay]:not(.is-hidden), [data-sync-details]:not(.is-hidden)'))
        .filter(function (region) { return !region.hasAttribute('inert'); });
      for (const region of confirmationInertRegions) region.setAttribute('inert', '');
      confirmationAccept.focus();
    }

    if (confirmationCancel) confirmationCancel.addEventListener('click', closeConfirmation);
    if (confirmationAccept) {
      confirmationAccept.addEventListener('click', function () {
        const action = confirmationAction;
        closeConfirmation();
        if (action) action();
      });
    }
    if (confirmationOverlay) {
      confirmationOverlay.addEventListener('click', function (event) {
        if (event.target === confirmationOverlay) closeConfirmation();
      });
      confirmationOverlay.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') {
          event.preventDefault();
          event.stopPropagation();
          closeConfirmation();
          return;
        }
        if (event.key !== 'Tab' || !confirmationCancel || !confirmationAccept) return;
        if (event.shiftKey && document.activeElement === confirmationCancel) {
          event.preventDefault();
          confirmationAccept.focus();
        } else if (!event.shiftKey && document.activeElement === confirmationAccept) {
          event.preventDefault();
          confirmationCancel.focus();
        }
      });
    }

    function bulkNoun() {
      const form = document.querySelector('[data-bulk-delete-form]');
      return form && form.dataset.bulkNoun ? form.dataset.bulkNoun : 'item';
    }

    function updateBulkSelection(card) {
      if (!card) return;
      const selections = Array.from(card.querySelectorAll('[data-bulk-selection]'));
      const selected = selections.filter(function (checkbox) { return checkbox.checked; });
      const selectAll = card.querySelector('[data-select-all]');
      const bulkForm = card.querySelector('[data-bulk-delete-form]');
      const toolbar = card.querySelector('[data-table-toolbar]');
      const button = card.querySelector('[data-bulk-delete-button]');
      const count = card.querySelector('[data-bulk-selection-count]');
      if (selectAll) {
        selectAll.checked = selections.length > 0 && selected.length === selections.length;
        selectAll.indeterminate = selected.length > 0 && selected.length < selections.length;
      }
      if (bulkForm) bulkForm.classList.toggle('is-hidden', selected.length === 0);
      if (toolbar) toolbar.classList.toggle('is-hidden', selected.length > 0);
      if (button) button.disabled = selected.length === 0;
      if (count) count.textContent = String(selected.length) + ' ' + bulkNoun() + (selected.length === 1 ? '' : 's') + ' selected';
    }

    document.addEventListener('click', function (event) {
      const clearBtn = event.target.closest('[data-bulk-clear]');
      if (!clearBtn) return;
      const card = clearBtn.closest('[data-list-card]');
      if (!card) return;
      for (const checkbox of card.querySelectorAll('[data-bulk-selection], [data-select-all]')) {
        checkbox.checked = false;
        checkbox.indeterminate = false;
      }
      updateBulkSelection(card);
    });

    document.addEventListener('change', function (event) {
      const card = event.target.closest('[data-list-card]');
      if (!card) return;
      if (event.target.matches('[data-select-all]')) {
        for (const checkbox of card.querySelectorAll('[data-bulk-selection]')) {
          checkbox.checked = event.target.checked;
        }
      } else if (!event.target.matches('[data-bulk-selection]')) {
        return;
      }
      updateBulkSelection(card);
    });

    document.addEventListener('submit', function (event) {
      const form = event.target.closest('form');
      if (!form || confirmedForms.delete(form)) return;

      let message = form.dataset.confirm || form.dataset.syncConfirm || '';
      if (!message && form.matches('[data-signing-rotate-form]')) {
        const grace = form.elements.namedItem('grace_period');
        if (grace && grace.value === '0s') {
          message = 'Rotate signing key with no grace period? The current key will be removed from JWKS and SAML metadata immediately.';
        }
      }
      if (form.matches('[data-bulk-delete-form]')) {
        const noun = form.dataset.bulkNoun || 'item';
        const selected = form.closest('[data-list-card]').querySelectorAll('[data-bulk-selection]:checked').length;
        const environment = document.body.dataset.environmentName || 'this environment';
        message = selected === 1
          ? 'Delete this ' + noun + ' from ' + environment + '?'
          : 'Delete ' + String(selected) + ' ' + noun + 's from ' + environment + '?';
        message += document.body.dataset.hasScimEnvironments === 'true'
          ? ' The deletion will be scheduled for its next SCIM sync.'
          : ' This permanently deletes the selected ' + noun + 's.';
      }
      if (!message) return;

      event.preventDefault();
      openConfirmation(message, function () {
        if (!form.isConnected) return;
        confirmedForms.add(form);
        form.requestSubmit();
      });
    });
    const initialListCard = document.querySelector('[data-list-card]');
    if (initialListCard) updateBulkSelection(initialListCard);

    const syncForms = Array.from(document.querySelectorAll('[data-sync-form]'));
    const syncSubmits = Array.from(document.querySelectorAll('[data-sync-submit]'));
    const syncProgress = document.querySelector('[data-sync-progress]');
    const syncMessage = document.querySelector('[data-sync-message]');
    const syncCount = document.querySelector('[data-sync-count]');
	const syncFill = document.querySelector('[data-sync-fill]');
    const syncProgressBar = document.querySelector('[data-sync-progressbar]');
    const syncCurrent = document.querySelector('[data-sync-current]');
    const syncTrace = document.querySelector('[data-sync-trace]');
    const syncDetails = document.querySelector('[data-sync-details]');
    const syncDetailsOpenButtons = Array.from(document.querySelectorAll('[data-sync-details-open]'));
    const syncDetailsCloseButtons = Array.from(document.querySelectorAll('[data-sync-details-close]'));
    const syncModalProgress = document.querySelector('[data-sync-modal-progress]');
    const syncModalMessage = document.querySelector('[data-sync-modal-message]');
    const syncModalCount = document.querySelector('[data-sync-modal-count]');
    const syncModalFill = document.querySelector('[data-sync-modal-fill]');
    const syncModalProgressBar = document.querySelector('[data-sync-modal-progressbar]');
    const syncModalTrace = document.querySelector('[data-sync-modal-trace]');
    const syncActivityComplete = document.querySelector('[data-sync-activity-complete]');
    const syncActivityRemaining = document.querySelector('[data-sync-activity-remaining]');
    const syncActivityList = document.querySelector('[data-sync-activity-list]');
    const syncActivityEmpty = document.querySelector('[data-sync-activity-empty]');
    const syncNewEvents = document.querySelector('[data-sync-new-events]');
    const syncCancelButtons = Array.from(document.querySelectorAll('[data-sync-cancel]'));
    let syncPollTimer = null;
    let syncPollFailures = 0;
    let reloadWhenSyncFinishes = false;
    let syncDetailsVisible = false;
    let syncJobDone = false;
    let syncEventSequence = 0;
    let syncNewEventCount = 0;
    const syncEventRows = new Map();

    function setSyncProgressState(container, job) {
      if (!container) return;
      container.classList.remove('is-error', 'is-rate-limited', 'is-success');
      if (job.error) container.classList.add('is-error');
      if (job.rateLimited && !job.error) container.classList.add('is-rate-limited');
      if (job.done && !job.error) container.classList.add('is-success');
    }

    function setSyncProgress(job) {
      if (!syncProgress || !job) return;
      syncProgress.classList.remove('is-hidden');
      setSyncProgressState(syncProgress, job);
      setSyncProgressState(syncModalProgress, job);
      if (syncMessage) syncMessage.textContent = job.message || job.error || 'Sync running';
      if (syncCount) syncCount.textContent = String(job.processed || 0) + ' / ' + String(job.total || 0);
	  if (syncFill) syncFill.style.width = String(job.percent || 0) + '%';
	  if (syncProgressBar) syncProgressBar.setAttribute('aria-valuenow', String(job.percent || 0));
      if (syncCurrent) syncCurrent.textContent = job.current || '';
	  if (syncModalMessage) syncModalMessage.textContent = job.message || job.error || 'Sync running';
	  if (syncModalCount) syncModalCount.textContent = String(job.processed || 0) + ' / ' + String(job.total || 0);
	  if (syncModalFill) syncModalFill.style.width = String(job.percent || 0) + '%';
	  if (syncModalProgressBar) syncModalProgressBar.setAttribute('aria-valuenow', String(job.percent || 0));
	  if (syncActivityComplete) syncActivityComplete.textContent = String(job.processed || 0) + ' completed';
	  if (syncActivityRemaining) {
		const remaining = Math.max((job.total || 0) - (job.processed || 0), 0);
		syncActivityRemaining.textContent = String(remaining) + ' remaining';
	  }
	  if (syncTrace) syncTrace.classList.toggle('is-hidden', !job.traceAvailable);
	  if (syncModalTrace) syncModalTrace.classList.toggle('is-hidden', !job.traceAvailable);
	  for (const button of syncDetailsOpenButtons) button.classList.remove('is-hidden');
	  for (const button of syncCancelButtons) {
		button.classList.toggle('is-hidden', !job.running);
		button.disabled = false;
	  }
		setSyncLock(Boolean(job.running));
      syncJobDone = Boolean(job.done);
    }

    // setSyncLock pauses only the controls whose forms the server rejects
    // while a sync runs (marked data-sync-disable), remembering which
    // buttons it disabled so deliberately disabled controls stay that way
    // when the sync ends. Queried live so swapped-in list cards are covered.
    function setSyncLock(running) {
      for (const button of syncSubmits) button.disabled = running;
      for (const button of document.querySelectorAll('form[data-sync-disable] button[type="submit"]')) {
        if (running) {
          if (button.disabled && button.dataset.syncLocked !== 'true') continue;
          button.dataset.syncLocked = 'true';
          button.disabled = true;
          continue;
        }
        if (button.dataset.syncLocked === 'true') {
          delete button.dataset.syncLocked;
          button.disabled = false;
        }
      }
      const banner = document.querySelector('[data-sync-lock-banner]');
      if (banner) banner.classList.toggle('is-hidden', !running);
    }

    function syncOperationTitle(event) {
      const verbs = { create: 'Create', update: 'Update', delete: 'Delete', check: 'Check' };
      const verb = verbs[event.operation] || event.operation || 'Process';
      const resource = event.resourceType || 'resource';
      return verb + ' ' + resource + ': ' + event.label;
    }

    function syncPhaseLabel(phase) {
      const labels = { running: 'In progress', done: 'Done', failed: 'Failed', waiting: 'Waiting' };
      return labels[phase] || phase;
    }

    function activityListAtBottom() {
      if (!syncActivityList) return true;
      return syncActivityList.scrollHeight - syncActivityList.scrollTop - syncActivityList.clientHeight < 24;
    }

    function updateNewEventsButton() {
      if (!syncNewEvents) return;
      syncNewEvents.classList.toggle('is-hidden', syncNewEventCount === 0);
      syncNewEvents.textContent = syncNewEventCount === 1 ? '1 new update' : String(syncNewEventCount) + ' new updates';
    }

    function renderSyncEvents(events) {
      if (!syncActivityList || !Array.isArray(events) || events.length === 0) return;
      const followActivity = activityListAtBottom();
      for (const event of events) {
        syncEventSequence = Math.max(syncEventSequence, event.sequence || 0);
        let row = syncEventRows.get(event.id);
        if (!row) {
          row = document.createElement('div');
          row.className = 'sync-activity-row';
          row.dataset.syncEvent = event.id;

          const title = document.createElement('div');
          title.className = 'sync-activity-title';
          row.appendChild(title);

          const state = document.createElement('div');
          state.className = 'sync-activity-state';
          row.appendChild(state);

          const detail = document.createElement('div');
          detail.className = 'sync-activity-detail';
          row.appendChild(detail);

          syncEventRows.set(event.id, row);
          syncActivityList.appendChild(row);
        }

        row.classList.remove('is-running', 'is-done', 'is-failed', 'is-waiting');
        row.classList.add('is-' + event.phase);
        row.querySelector('.sync-activity-title').textContent = syncOperationTitle(event);
        row.querySelector('.sync-activity-state').textContent = syncPhaseLabel(event.phase);
        const detail = row.querySelector('.sync-activity-detail');
        detail.textContent = event.detail || '';
        detail.hidden = !event.detail;
      }

      if (syncActivityEmpty) syncActivityEmpty.hidden = syncEventRows.size > 0;
      if (followActivity) {
        syncActivityList.scrollTop = syncActivityList.scrollHeight;
        syncNewEventCount = 0;
      } else if (syncDetailsVisible) {
        syncNewEventCount += events.length;
      }
      updateNewEventsButton();
    }

    function resetSyncActivity() {
      syncEventSequence = 0;
      syncNewEventCount = 0;
      for (const row of syncEventRows.values()) row.remove();
      syncEventRows.clear();
      if (syncActivityEmpty) syncActivityEmpty.hidden = false;
      updateNewEventsButton();
    }

    let syncDetailsPreviousFocus = null;
    function openSyncDetails(refresh) {
      if (!syncDetails) return;
      syncDetailsPreviousFocus = document.activeElement;
      syncDetails.classList.remove('is-hidden');
      syncDetails.setAttribute('aria-hidden', 'false');
      syncDetailsVisible = true;
	  for (const region of document.querySelectorAll('.topbar, .app, .footer')) {
		region.setAttribute('inert', '');
		region.setAttribute('aria-hidden', 'true');
	  }
      const close = syncDetails.querySelector('[data-sync-details-close]');
      if (close) close.focus();
      if (refresh !== false && !syncPollTimer) pollSyncStatus();
    }

    function closeSyncDetails() {
      if (!syncDetails || !syncDetailsVisible) return;
      syncDetails.classList.add('is-hidden');
      syncDetails.setAttribute('aria-hidden', 'true');
      syncDetailsVisible = false;
	  for (const region of document.querySelectorAll('.topbar, .app, .footer')) {
		region.removeAttribute('inert');
		region.removeAttribute('aria-hidden');
	  }
      if (reloadWhenSyncFinishes && syncJobDone) {
        window.location.reload();
        return;
      }
      const returnFocus = (syncDetailsPreviousFocus && syncDetailsPreviousFocus.isConnected && syncDetailsPreviousFocus) ||
        syncDetailsOpenButtons.find(button => !button.classList.contains('is-hidden')) ||
        syncSubmits[0];
      syncDetailsPreviousFocus = null;
      if (returnFocus) returnFocus.focus();
    }

    function syncStatusURL() {
      const statusURL = new URL('/sync/status', window.location.href);
      statusURL.searchParams.set('environment', document.body.dataset.environmentId || '');
      statusURL.searchParams.set('after', String(syncEventSequence));
      return statusURL;
    }

    async function pollSyncStatus() {
      syncPollTimer = null;
      try {
        const response = await fetch(syncStatusURL(), {
          headers: { 'Accept': 'application/json' }
        });
        if (!response.ok) {
          throw new Error('sync status failed: ' + response.status);
        }
        const job = await response.json();
        syncPollFailures = 0;
        if (!job) return;
        setSyncProgress(job);
        renderSyncEvents(job.events);
        if (job && job.running) {
          syncPollTimer = setTimeout(pollSyncStatus, 750);
          return;
        }
        syncPollTimer = null;
        if (job && job.done && reloadWhenSyncFinishes) {
          if (!syncDetailsVisible) window.location.reload();
        }
      } catch (err) {
        console.error(err);
        syncPollFailures += 1;
        if (syncPollFailures < 8) {
          // A dropped request must not orphan the server-side job: keep
          // polling with backoff instead of freezing the progress view.
          if (syncMessage) syncMessage.textContent = 'Reconnecting to sync status…';
          syncPollTimer = setTimeout(pollSyncStatus, Math.min(1000 * syncPollFailures, 5000));
          return;
        }
        if (syncMessage) syncMessage.textContent = err.message;
        if (syncProgress) syncProgress.classList.add('is-error');
        for (const button of syncSubmits) button.disabled = false;
      }
    }

    for (const form of syncForms) {
      form.addEventListener('submit', async function (event) {
        event.preventDefault();
        if (syncPollTimer) clearTimeout(syncPollTimer);
        syncPollTimer = null;
        syncPollFailures = 0;
        reloadWhenSyncFinishes = true;
        syncJobDone = false;
        resetSyncActivity();
        openSyncDetails(false);
        for (const button of syncSubmits) button.disabled = true;
        const kind = form.dataset.syncKind || 'sync';
        setSyncProgress({ running: true, message: 'Starting ' + kind + ' for ' + (document.body.dataset.environmentName || 'the active environment'), processed: 0, total: 0, percent: 0 });
        try {
          const response = await fetch(form.action, {
            method: 'POST',
            body: new FormData(form),
            headers: {
              'Accept': 'application/json',
              'X-Requested-With': 'fetch'
            }
          });
          const job = await response.json();
          if (!response.ok) {
            throw new Error(job.error || job.message || kind + ' could not start');
          }
          setSyncProgress(job);
          renderSyncEvents(job.events);
          syncPollTimer = setTimeout(pollSyncStatus, 300);
        } catch (err) {
          console.error(err);
          setSyncProgress({ done: true, error: err.message, message: err.message, percent: 100 });
        }
      });
    }

    for (const button of syncCancelButtons) {
      button.addEventListener('click', async function () {
		for (const candidate of syncCancelButtons) candidate.disabled = true;
		const form = new FormData();
		form.set('environment', document.body.dataset.environmentId || '');
		try {
		  const response = await fetch('/sync/cancel', {
			method: 'POST',
			body: form,
			headers: { 'Accept': 'application/json', 'X-Requested-With': 'fetch' }
		  });
		  const result = await response.json();
		  if (!response.ok) throw new Error(result.error || 'sync could not be cancelled');
		  if (syncMessage) syncMessage.textContent = result.message;
		  if (syncModalMessage) syncModalMessage.textContent = result.message;
		  if (!syncPollTimer) syncPollTimer = setTimeout(pollSyncStatus, 100);
		} catch (err) {
		  console.error(err);
		  for (const candidate of syncCancelButtons) candidate.disabled = false;
		  if (syncMessage) syncMessage.textContent = err.message;
		}
      });
    }

    if (syncProgress && syncProgress.dataset.syncActive === 'true') {
      reloadWhenSyncFinishes = true;
      pollSyncStatus();
    }

    for (const button of syncDetailsOpenButtons) {
      button.addEventListener('click', openSyncDetails);
    }
    for (const button of syncDetailsCloseButtons) {
      button.addEventListener('click', closeSyncDetails);
    }
    if (syncDetails) {
      let syncMouseDownOnBackdrop = false;
      syncDetails.addEventListener('mousedown', function (event) {
        syncMouseDownOnBackdrop = event.target === syncDetails;
      });
      syncDetails.addEventListener('mouseup', function (event) {
        if (syncMouseDownOnBackdrop && event.target === syncDetails) closeSyncDetails();
        syncMouseDownOnBackdrop = false;
      });
      syncDetails.addEventListener('keydown', function (event) {
        if (syncDetailsVisible) trapTabKey(syncDetails, event);
      });
    }
    if (syncNewEvents) {
      syncNewEvents.addEventListener('click', function () {
        if (syncActivityList) syncActivityList.scrollTop = syncActivityList.scrollHeight;
        syncNewEventCount = 0;
        updateNewEventsButton();
      });
    }
    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape') return;
      if (confirmationOverlay && !confirmationOverlay.classList.contains('is-hidden')) {
        event.preventDefault();
        closeConfirmation();
        return;
      }
      if (syncDetailsVisible) {
        event.preventDefault();
        closeSyncDetails();
        return;
      }
      const openUpdate = document.querySelector('.update-control[open]');
      if (openUpdate) {
        event.preventDefault();
        openUpdate.open = false;
        return;
      }
      if (activeOverlay) closeActiveOverlay();
    });
