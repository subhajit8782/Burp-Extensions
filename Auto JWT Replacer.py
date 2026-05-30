# -*- coding: utf-8 -*-
# =============================================================================
#  JWT Auto-Replacer -- Burp Suite Extension (Python/Jython)
# =============================================================================
#  Purpose  : Fetch the latest JWT from Proxy HTTP History and automatically
#             replace the stale JWT in every Repeater request before it is sent.
#
#  API      : Legacy Burp Extender API via Jython 2.7
#  Requires : Jython Standalone JAR (configured in Burp -> Options -> Python env)
#
#  Interfaces implemented:
#    IBurpExtender    -- Entry point / wiring
#    IHttpListener    -- Intercept Repeater requests for JWT replacement
#    IProxyListener   -- Capture fresh JWTs from live proxy traffic
#    ITab             -- Register a UI panel inside Burp Suite
# =============================================================================

import re
import threading
import time

# -- Burp API imports ----------------------------------------------------------
from burp import IBurpExtender
from burp import IHttpListener
from burp import IProxyListener
from burp import ITab

# -- Java/Swing imports (available via Jython) ---------------------------------
from javax.swing import (
    JPanel, JLabel, JTextArea, JButton,
    JScrollPane, SwingUtilities, BorderFactory
)
from java.awt import (
    BorderLayout, GridBagLayout,
    GridBagConstraints, Insets,
    Font, Color, FlowLayout
)
from java.lang import Runnable


# =============================================================================
#  JwtStore -- Thread-safe singleton holding the latest captured JWT
# =============================================================================

class JwtStore(object):
    """
    Thread-safe store for the latest observed JWT token.
    Uses a threading.Lock for safe concurrent reads/writes between:
      - the ProxyListener (writer)
      - the HttpListener  (reader, hot path)
      - the UI thread     (reader)
    """

    # Standard JWT regex: Header.Payload.Signature, all Base64URL-encoded
    JWT_PATTERN = re.compile(
        r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
    )

    # JSON field names commonly used to carry tokens
    TOKEN_FIELDS = [
        "access_token", "token", "id_token", "jwt",
        "accessToken",  "idToken", "authToken", "auth_token",
        "refresh_token", "refreshToken"
    ]

    _instance = None
    _lock      = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(JwtStore, cls).__new__(cls)
            cls._instance._init()
        return cls._instance

    def _init(self):
        self._jwt             = None      # Latest JWT string
        self._source          = "None"    # URL / label of where it was found
        self._last_updated    = 0         # epoch float
        self._replacement_cnt = 0         # running counter
        self._rw_lock         = threading.Lock()

    # -- Writers ---------------------------------------------------------------

    def update_jwt(self, new_jwt, source="Unknown"):
        """
        Update the stored JWT only if new_jwt is valid and differs from current.
        Returns True if the store was actually updated.
        """
        if not new_jwt:
            return False
        new_jwt = new_jwt.strip()
        if not self.JWT_PATTERN.match(new_jwt):
            return False

        with self._rw_lock:
            if new_jwt == self._jwt:
                return False               # No-op -- already current
            self._jwt          = new_jwt
            self._source       = source
            self._last_updated = time.time()
            return True

    def increment_count(self):
        with self._rw_lock:
            self._replacement_cnt += 1

    def clear(self):
        with self._rw_lock:
            self._jwt          = None
            self._source       = "None"
            self._last_updated = 0

    # -- Readers ---------------------------------------------------------------

    @property
    def latest_jwt(self):
        with self._rw_lock:
            return self._jwt

    @property
    def source(self):
        with self._rw_lock:
            return self._source

    @property
    def last_updated(self):
        with self._rw_lock:
            return self._last_updated

    @property
    def replacement_count(self):
        with self._rw_lock:
            return self._replacement_cnt

    # -- Utility ---------------------------------------------------------------

    @classmethod
    def extract_from_text(cls, text):
        """Extract the first JWT found anywhere in a string."""
        if not text:
            return None
        m = cls.JWT_PATTERN.search(text)
        return m.group(0) if m else None

    @classmethod
    def extract_from_json_body(cls, body):
        """
        Fast token-field extractor for common JSON key names.
        Works on both minified and pretty-printed JSON without
        requiring a full JSON parse (performance-sensitive path).
        """
        if not body:
            return None
        for field in cls.TOKEN_FIELDS:
            pattern = r'"' + re.escape(field) + r'"\s*:\s*"(eyJ[^"]+)"'
            m = re.search(pattern, body)
            if m:
                return m.group(1)
        return None


# =============================================================================
#  BurpExtender -- Main entry point implementing all required interfaces
# =============================================================================

class BurpExtender(IBurpExtender, IHttpListener, IProxyListener, ITab):

    EXTENSION_NAME = "JWT Auto-Replacer (Repeater)"

    # Burp tool flag for Repeater (legacy API constant)
    TOOL_REPEATER = 64
    TOOL_PROXY    = 4

    # -- IBurpExtender ---------------------------------------------------------

    def registerExtenderCallbacks(self, callbacks):
        """
        Extension entry point.
        Called once by Burp when the extension is loaded.
        """
        self._callbacks = callbacks
        self._helpers   = callbacks.getHelpers()
        self._store     = JwtStore()
        self._log       = callbacks.printOutput
        self._err       = callbacks.printError

        callbacks.setExtensionName(self.EXTENSION_NAME)

        # Build and register the UI tab first
        self._build_ui()
        callbacks.addSuiteTab(self)

        # Register HTTP listener (Repeater request interceptor)
        callbacks.registerHttpListener(self)

        # Register Proxy listener (JWT capture from live traffic)
        callbacks.registerProxyListener(self)

        # Bootstrap: scan all existing proxy history in the background
        bootstrap = threading.Thread(
            target=self._scan_proxy_history,
            name="JWT-Replacer-Bootstrap"
        )
        bootstrap.daemon = True
        bootstrap.start()

        self._log("[JWT-Replacer] Extension loaded. Scanning proxy history...")

    # =========================================================================
    #  IHttpListener -- Intercepts requests; replaces JWT ONLY in Repeater
    # =========================================================================

    def processHttpMessage(self, tool_flag, is_request, message_info):
        """
        Called for every HTTP message across ALL Burp tools.
        We filter to REPEATER + outgoing requests only.
        """
        # Guard 1: Only intercept outgoing requests
        if not is_request:
            return

        # Guard 2: Only act on Repeater
        if tool_flag != self.TOOL_REPEATER:
            return

        # Guard 3: JWT must already be captured
        latest_jwt = self._store.latest_jwt
        if not latest_jwt:
            self._log(
                "[JWT-Replacer] WARNING: Repeater request intercepted "
                "but no JWT in store yet."
            )
            return

        # Perform replacement
        request_bytes       = message_info.getRequest()
        modified, was_changed = self._replace_jwt_in_request(
            request_bytes, latest_jwt
        )

        if was_changed:
            message_info.setRequest(modified)
            self._store.increment_count()
            self._log(
                "[JWT-Replacer] JWT replaced in Repeater request. "
                "Total replacements: {}".format(self._store.replacement_count)
            )
            self._refresh_ui()

    # =========================================================================
    #  IProxyListener -- Captures latest JWT from all proxy responses
    # =========================================================================

    def processProxyMessage(self, is_request, message):
        """
        Called for every Proxy message.
        We only care about RESPONSES -- that is where tokens live.
        """
        if is_request:
            return

        message_info = message.getMessageInfo()
        response     = message_info.getResponse()
        request      = message_info.getRequest()

        if response is None:
            return

        source_url = str(message_info.getUrl())
        updated    = self._extract_and_store_jwt(request, response, source_url)

        if updated:
            self._log(
                "[JWT-Replacer] JWT updated from: {}".format(source_url)
            )
            self._refresh_ui()

    # =========================================================================
    #  ITab -- Registers a custom tab in Burp UI
    # =========================================================================

    def getTabCaption(self):
        return "JWT Replacer"

    def getUiComponent(self):
        return self._root_panel

    # =========================================================================
    #  JWT Replacement Logic
    # =========================================================================

    def _replace_jwt_in_request(self, request_bytes, new_jwt):
        """
        Apply JWT replacement across all locations in a raw request:
          1. Authorization: Bearer <jwt>
          2. Any other header containing a JWT
          3. JSON request body
          4. URL query parameters

        Returns (modified_bytes, was_changed: bool)
        """
        analyzed     = self._helpers.analyzeRequest(request_bytes)
        headers      = list(analyzed.getHeaders())
        body_offset  = analyzed.getBodyOffset()
        body_bytes   = request_bytes[body_offset:]
        body_str     = self._helpers.bytesToString(body_bytes)

        changed     = False
        new_headers = []

        # 1 & 2: Replace JWT in headers
        for header in headers:
            replaced_header = self._replace_jwt_in_header(header, new_jwt)
            if replaced_header != header:
                changed = True
            new_headers.append(replaced_header)

        # 3: Replace JWT in body
        new_body_str = JwtStore.JWT_PATTERN.sub(new_jwt, body_str)
        if new_body_str != body_str:
            changed = True

        if not changed:
            return request_bytes, False

        # Rebuild the request from modified headers + body
        new_body_bytes = self._helpers.stringToBytes(new_body_str)
        new_request    = self._helpers.buildHttpMessage(
            new_headers, new_body_bytes
        )
        return new_request, True

    def _replace_jwt_in_header(self, header, new_jwt):
        """
        Replace JWT inside a single header string.
        Handles:
          - Authorization: Bearer <jwt>
          - Any custom header containing eyJ...
        """
        if not header:
            return header

        # Bearer token (case-insensitive match)
        bearer_pattern = re.compile(
            r'(Bearer\s+)(eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)',
            re.IGNORECASE
        )
        if bearer_pattern.search(header):
            return bearer_pattern.sub(
                lambda m: m.group(1) + new_jwt,
                header
            )

        # Any other header containing a raw JWT
        if JwtStore.JWT_PATTERN.search(header):
            return JwtStore.JWT_PATTERN.sub(new_jwt, header)

        return header

    # =========================================================================
    #  JWT Extraction from Proxy Traffic
    # =========================================================================

    def _extract_and_store_jwt(self, request_bytes, response_bytes, source):
        """
        Try to extract a JWT from a response (and fallback to request).
        Strategies (highest to lowest priority):
          1. JSON body field  (access_token, token, id_token, etc.)
          2. Authorization: Bearer in the originating request
          3. Raw JWT pattern anywhere in response body
          4. Set-Cookie header in response
        """
        analyzed_resp = self._helpers.analyzeResponse(response_bytes)
        body_offset   = analyzed_resp.getBodyOffset()
        body_bytes    = response_bytes[body_offset:]
        body_str      = self._helpers.bytesToString(body_bytes)
        candidate     = None

        # Strategy 1: JSON body fields
        candidate = JwtStore.extract_from_json_body(body_str)

        # Strategy 2: Authorization header from original request
        if not candidate and request_bytes:
            analyzed_req = self._helpers.analyzeRequest(request_bytes)
            for hdr in analyzed_req.getHeaders():
                hdr_lower = hdr.lower()
                if hdr_lower.startswith("authorization:"):
                    value = hdr[len("authorization:"):].strip()
                    if value.lower().startswith("bearer "):
                        token = value[7:].strip()
                        if token.startswith("eyJ"):
                            candidate = token
                            source   += " [request auth header]"
                    break

        # Strategy 3: Raw JWT anywhere in response body
        if not candidate:
            candidate = JwtStore.extract_from_text(body_str)

        # Strategy 4: Set-Cookie containing a JWT
        if not candidate:
            for hdr in analyzed_resp.getHeaders():
                if hdr.lower().startswith("set-cookie:"):
                    cookie_jwt = JwtStore.extract_from_text(hdr)
                    if cookie_jwt:
                        candidate = cookie_jwt
                        source   += " [set-cookie]"
                        break

        if candidate:
            return self._store.update_jwt(candidate, source)

        return False

    # =========================================================================
    #  History Bootstrap -- runs on background thread
    # =========================================================================

    def _scan_proxy_history(self):
        """
        Walk all existing proxy history entries to bootstrap the JWT store.
        Runs once on extension load on a background daemon thread.
        """
        try:
            history = self._callbacks.getProxyHistory()
            total   = len(history)
            self._log(
                "[JWT-Replacer] Scanning {} proxy history entries...".format(total)
            )

            updates = 0
            for entry in history:
                req  = entry.getRequest()
                resp = entry.getResponse()
                url  = str(entry.getUrl())
                if self._extract_and_store_jwt(req, resp, url):
                    updates += 1

            if self._store.latest_jwt:
                status = "JWT found ({} updates).".format(updates)
            else:
                status = "No JWT found in history."

            self._log(
                "[JWT-Replacer] Bootstrap complete. {}".format(status)
            )
            self._refresh_ui()

        except Exception as e:
            self._err(
                "[JWT-Replacer] Bootstrap error: {}".format(str(e))
            )

    # =========================================================================
    #  Swing UI Tab -- All plain ASCII strings, no emoji/unicode literals
    # =========================================================================

    def _build_ui(self):
        """
        Build the Swing-based UI tab panel.
        Blocks briefly to ensure the panel exists before Burp calls
        getUiComponent().
        """
        done_event = threading.Event()
        ext        = self

        class BuildRunnable(Runnable):
            def run(self):
                ext._build_ui_on_edt()
                done_event.set()

        SwingUtilities.invokeLater(BuildRunnable())
        done_event.wait(timeout=5)

    def _build_ui_on_edt(self):
        """Must be called on the Swing Event Dispatch Thread."""

        # -- Root panel --------------------------------------------------------
        self._root_panel = JPanel(BorderLayout(10, 10))
        self._root_panel.setBorder(
            BorderFactory.createEmptyBorder(12, 12, 12, 12)
        )

        # -- Title -------------------------------------------------------------
        title = JLabel("JWT Auto-Replacer  --  Repeater Mode")
        title.setFont(title.getFont().deriveFont(Font.BOLD, 15.0))
        self._root_panel.add(title, BorderLayout.NORTH)

        # -- Centre: info grid -------------------------------------------------
        info_panel = JPanel(GridBagLayout())
        gbc        = GridBagConstraints()
        gbc.anchor = GridBagConstraints.WEST
        gbc.insets = Insets(5, 5, 5, 5)

        def add_row(label_text, widget, row):
            gbc.gridx   = 0
            gbc.gridy   = row
            gbc.fill    = GridBagConstraints.NONE
            gbc.weightx = 0
            gbc.gridwidth = 1
            info_panel.add(JLabel(label_text), gbc)
            gbc.gridx   = 1
            gbc.fill    = GridBagConstraints.HORIZONTAL
            gbc.weightx = 1.0
            info_panel.add(widget, gbc)

        # Status
        self._status_label = JLabel("No JWT captured yet")
        self._status_label.setForeground(Color.ORANGE.darker())
        add_row("Status:", self._status_label, 0)

        # Source
        self._source_label = JLabel("-")
        add_row("Source URL:", self._source_label, 1)

        # Timestamp
        self._time_label = JLabel("-")
        add_row("Last Updated:", self._time_label, 2)

        # Replacement count
        self._count_label = JLabel("0")
        self._count_label.setFont(
            self._count_label.getFont().deriveFont(Font.BOLD)
        )
        add_row("Replacements Made:", self._count_label, 3)

        # JWT token display area
        gbc.gridx     = 0
        gbc.gridy     = 4
        gbc.gridwidth = 2
        gbc.fill      = GridBagConstraints.BOTH
        gbc.weighty   = 1.0

        jwt_area_panel = JPanel(BorderLayout())
        jwt_area_panel.setBorder(
            BorderFactory.createTitledBorder(
                "Current JWT Token (auto-updated from Proxy History)"
            )
        )
        self._jwt_display = JTextArea(8, 70)
        self._jwt_display.setLineWrap(True)
        self._jwt_display.setWrapStyleWord(False)
        self._jwt_display.setEditable(False)
        self._jwt_display.setFont(Font(Font.MONOSPACED, Font.PLAIN, 11))
        self._jwt_display.setText(
            "Waiting for JWT from proxy history..."
        )
        jwt_area_panel.add(
            JScrollPane(self._jwt_display), BorderLayout.CENTER
        )
        info_panel.add(jwt_area_panel, gbc)

        self._root_panel.add(info_panel, BorderLayout.CENTER)

        # -- South: action buttons ---------------------------------------------
        btn_panel = JPanel(FlowLayout(FlowLayout.LEFT))

        rescan_btn = JButton("Rescan Proxy History")
        rescan_btn.addActionListener(
            lambda e: self._on_rescan_clicked()
        )

        clear_btn = JButton("Clear Stored JWT")
        clear_btn.addActionListener(
            lambda e: self._on_clear_clicked()
        )

        self._rescan_btn = rescan_btn
        btn_panel.add(rescan_btn)
        btn_panel.add(clear_btn)
        self._root_panel.add(btn_panel, BorderLayout.SOUTH)

    # -- Button Handlers -------------------------------------------------------

    def _on_rescan_clicked(self):
        self._status_label.setText("Rescanning proxy history...")
        self._status_label.setForeground(Color.BLUE)
        self._rescan_btn.setEnabled(False)
        ext = self

        class RescanThread(threading.Thread):
            def run(self):
                ext._scan_proxy_history()

                class EnableBtn(Runnable):
                    def run(self):
                        ext._rescan_btn.setEnabled(True)

                SwingUtilities.invokeLater(EnableBtn())

        t = RescanThread()
        t.daemon = True
        t.start()

    def _on_clear_clicked(self):
        self._store.clear()

        class ResetUI(Runnable):
            def __init__(self, ext):
                self._ext = ext

            def run(self):
                self._ext._status_label.setText("JWT cleared manually")
                self._ext._status_label.setForeground(Color.ORANGE.darker())
                self._ext._jwt_display.setText("-")
                self._ext._source_label.setText("-")
                self._ext._time_label.setText("-")
                self._ext._count_label.setText("0")

        SwingUtilities.invokeLater(ResetUI(self))

    # -- UI Refresh ------------------------------------------------------------

    def _refresh_ui(self):
        """Push latest store values to the UI. Always dispatched on EDT."""
        store = self._store
        ext   = self

        class Refresh(Runnable):
            def run(self):
                jwt = store.latest_jwt
                if jwt:
                    ext._status_label.setText(
                        "ACTIVE -- JWT is live and will be auto-replaced"
                    )
                    ext._status_label.setForeground(Color(0, 150, 0))
                    ext._jwt_display.setText(jwt)
                    ext._source_label.setText(store.source)
                    if store.last_updated:
                        ext._time_label.setText(
                            time.strftime(
                                "%Y-%m-%d  %H:%M:%S",
                                time.localtime(store.last_updated)
                            )
                        )
                    else:
                        ext._time_label.setText("-")
                else:
                    ext._status_label.setText("No JWT captured yet")
                    ext._status_label.setForeground(Color.ORANGE.darker())

                ext._count_label.setText(str(store.replacement_count))

        SwingUtilities.invokeLater(Refresh())