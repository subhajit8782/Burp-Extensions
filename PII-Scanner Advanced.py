# -*- coding: utf-8 -*-
# =============================================================================
#  PII Disclosure Scanner -- Burp Suite Professional Extension
# =============================================================================
#  Purpose   : Detect customer PII in HTTP responses during:
#                - Passive Scan (automatic, in-scope)
#                - Active Scan  (all insertion points)
#                - HTTP History (full scan on load + rescan button)
#                - All Tools    (Proxy, Repeater, Intruder, etc.)
#              Raises issues under Target -> Site Map with highlights.
#
#  ENHANCED  : Context-aware detection using field names, headers, and patterns
#              to minimize false positives significantly.
#              In-scope filtering for targeted scanning.
#
#  KEY FIX   : applyMarkers() requires Java int[] not Python list.
#              Use jarray.array([start, end], 'i') for every marker.
#
#  API       : Burp Legacy Extender API via Jython 2.7
# =============================================================================

import re
import threading
import time
import json

# -- CRITICAL: jarray creates real Java primitive arrays ----------------------
from jarray import array as jarray

from burp import IBurpExtender
from burp import IScannerCheck
from burp import IScanIssue
from burp import IHttpListener
from burp import ITab

from javax.swing import (
    JPanel, JLabel, JTable, JScrollPane,
    SwingUtilities, BorderFactory, JButton,
    JProgressBar, Box, JComboBox, JTextField,
    JSeparator, SwingConstants, JCheckBox
)
from javax.swing.table import DefaultTableModel, TableRowSorter
from java.awt import (
    BorderLayout, GridBagLayout, GridBagConstraints,
    Insets, Font, Color, FlowLayout, Dimension
)
from java.lang import Runnable
from java.util import ArrayList
from javax.swing import RowFilter


# =============================================================================
#  Safe byte-array -> string
# =============================================================================

def safe_bytes_to_str(raw):
    """
    Convert Java byte[] to Python string.
    Handles Java null wrapped in Jython PyObject safely.
    Returns empty string on any failure.
    """
    if raw is None:
        return ""
    try:
        return "".join(chr(b & 0xFF) for b in raw)
    except Exception:
        return ""


# =============================================================================
#  Context Extractor - Extract field names and headers
# =============================================================================

class ContextExtractor(object):
    """
    Extracts context information from HTTP responses to reduce false positives.
    Looks for JSON field names, XML tags, form field names, and headers.
    """
    
    @staticmethod
    def extract_json_context(text, position, window=200):
        """
        Extract JSON field name near the given position.
        Returns the field name if found, None otherwise.
        """
        start = max(0, position - window)
        end = min(len(text), position + window)
        snippet = text[start:end]
        
        # Look for JSON field pattern: "field_name": "value"
        patterns = [
            r'"([a-zA-Z_][a-zA-Z0-9_]{0,50})"\s*:\s*"[^"]*',  # Standard JSON
            r"'([a-zA-Z_][a-zA-Z0-9_]{0,50})'\s*:\s*'[^']*",  # Single quotes
            r'\b([a-zA-Z_][a-zA-Z0-9_]{0,50})\s*:\s*"[^"]*',   # Unquoted keys
        ]
        
        for pattern in patterns:
            matches = re.finditer(pattern, snippet)
            for match in matches:
                # Check if the value part contains our position
                if start + match.start() <= position <= start + match.end():
                    return match.group(1).lower()
        
        return None
    
    @staticmethod
    def extract_xml_context(text, position, window=200):
        """
        Extract XML tag name near the given position.
        Returns the tag name if found, None otherwise.
        """
        start = max(0, position - window)
        end = min(len(text), position + window)
        snippet = text[start:end]
        
        # Look for XML patterns: <tag>value</tag>
        pattern = r'<([a-zA-Z_][a-zA-Z0-9_\-]{0,50})>([^<]*)</\1>'
        matches = re.finditer(pattern, snippet)
        
        for match in matches:
            # Check if the value part contains our position
            value_start = start + match.start(2)
            value_end = start + match.end(2)
            if value_start <= position <= value_end:
                return match.group(1).lower()
        
        return None
    
    @staticmethod
    def extract_form_context(text, position, window=300):
        """
        Extract form field name near the given position.
        Returns the field name if found, None otherwise.
        """
        start = max(0, position - window)
        end = min(len(text), position + window)
        snippet = text[start:end]
        
        # Look for form field patterns: name="field" value="..."
        patterns = [
            r'name\s*=\s*["\']([a-zA-Z_][a-zA-Z0-9_\-]{0,50})["\'][^>]*value\s*=\s*["\']([^"\']*)["\']',
            r'value\s*=\s*["\']([^"\']*)["\'][^>]*name\s*=\s*["\']([a-zA-Z_][a-zA-Z0-9_\-]{0,50})["\']',
        ]
        
        for pattern in patterns:
            matches = re.finditer(pattern, snippet, re.IGNORECASE)
            for match in matches:
                # Check if any group contains our position
                if start + match.start() <= position <= start + match.end():
                    # Return the field name (could be in group 1 or 2 depending on pattern)
                    for group in match.groups():
                        if group and re.match(r'^[a-zA-Z_]', group):
                            return group.lower()
        
        return None
    
    @staticmethod
    def extract_table_context(text, position, window=400):
        """
        Extract table header or column name near the given position.
        Returns the header name if found, None otherwise.
        """
        start = max(0, position - window)
        end = min(len(text), position + window)
        snippet = text[start:end]
        
        # Look for table header patterns
        patterns = [
            r'<th[^>]*>([a-zA-Z_][a-zA-Z0-9_\s\-]{0,50})</th>',
            r'<td[^>]*data-label\s*=\s*["\']([a-zA-Z_][a-zA-Z0-9_\s\-]{0,50})["\']',
        ]
        
        for pattern in patterns:
            matches = re.finditer(pattern, snippet, re.IGNORECASE)
            for match in matches:
                if start + match.start() <= position <= start + match.end():
                    return match.group(1).strip().lower()
        
        return None
    
    @staticmethod
    def get_context(text, position):
        """
        Get the most relevant context for the given position.
        Tries JSON, XML, Form, and Table contexts in order.
        """
        contexts = []
        
        json_ctx = ContextExtractor.extract_json_context(text, position)
        if json_ctx:
            contexts.append(json_ctx)
        
        xml_ctx = ContextExtractor.extract_xml_context(text, position)
        if xml_ctx:
            contexts.append(xml_ctx)
        
        form_ctx = ContextExtractor.extract_form_context(text, position)
        if form_ctx:
            contexts.append(form_ctx)
        
        table_ctx = ContextExtractor.extract_table_context(text, position)
        if table_ctx:
            contexts.append(table_ctx)
        
        return contexts


# =============================================================================
#  PiiPatterns with Context-Aware False Positive Reduction
# =============================================================================

class PiiPatterns(object):

    # Common false positive patterns to exclude globally
    FALSE_POSITIVE_PATTERNS = [
        re.compile(r'(?i)(example|test|dummy|sample|placeholder|fake|demo|null|undefined|none|n/?a)', re.I),
        re.compile(r'^(1234|0000|9999|1111|5555)', re.I),  # Common test numbers
        re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}', re.I),  # ISO timestamps
    ]
    
    # Context indicators for each PII type
    CONTEXT_INDICATORS = {
        'aadhaar': [
            'aadhaar', 'aadhar', 'uid', 'uidai', 'unique_id', 'identification',
            'id_number', 'national_id', 'citizen_id'
        ],
        'pan': [
            'pan', 'pan_card', 'pancard', 'permanent_account', 'tax_id',
            'income_tax', 'it_number'
        ],
        'mobile': [
            'mobile', 'phone', 'cell', 'contact', 'telephone', 'tel', 'msisdn',
            'phone_number', 'mobile_number', 'cell_number', 'contact_number'
        ],
        'email': [
            'email', 'mail', 'e_mail', 'email_address', 'mail_id',
            'contact_email', 'user_email', 'customer_email'
        ],
        'card': [
            'card', 'credit', 'debit', 'payment', 'cc', 'card_number',
            'credit_card', 'debit_card', 'card_no', 'pan_number'  # pan_number for cards, not PAN card
        ],
        'cvv': [
            'cvv', 'cvc', 'cvv2', 'cvc2', 'security_code', 'card_security',
            'verification_code', 'verification_value'
        ],
        'account': [
            'account', 'bank_account', 'acc', 'account_number', 'acc_no',
            'bank_acc', 'account_no', 'acct'
        ],
        'ifsc': [
            'ifsc', 'ifsc_code', 'bank_code', 'branch_code', 'swift'
        ],
        'upi': [
            'upi', 'vpa', 'upi_id', 'virtual_payment', 'payment_address',
            'upi_address', 'vpa_id'
        ],
        'passport': [
            'passport', 'passport_number', 'passport_no', 'travel_document',
            'passport_id'
        ],
        'license': [
            'license', 'licence', 'driving_license', 'dl', 'dl_number',
            'driver_license', 'driving_licence'
        ],
        'voter': [
            'voter', 'epic', 'voter_id', 'election', 'voter_card',
            'electoral_id'
        ],
        'gst': [
            'gst', 'gstin', 'gst_number', 'tax_id', 'vat', 'tin'
        ],
        'dob': [
            'dob', 'birth', 'birthdate', 'date_of_birth', 'birth_date',
            'birthday', 'born'
        ],
        'address': [
            'address', 'addr', 'location', 'residence', 'street',
            'billing_address', 'shipping_address', 'postal_address'
        ],
        'pincode': [
            'pin', 'pincode', 'postal', 'zip', 'postal_code', 'zip_code',
            'postcode'
        ],
        'name': [
            'name', 'full_name', 'customer_name', 'user_name', 'first_name',
            'last_name', 'fname', 'lname', 'fullname'
        ],
        'token': [
            'token', 'session', 'auth', 'access', 'bearer', 'api_key',
            'secret', 'key', 'session_id', 'auth_token', 'access_token'
        ],
        'imei': [
            'imei', 'device_id', 'device_identifier', 'hardware_id',
            'mobile_id'
        ],
        'gps': [
            'gps', 'latitude', 'longitude', 'lat', 'lng', 'lon', 'location',
            'coordinates', 'geo', 'position'
        ]
    }

    @staticmethod
    def _is_likely_false_positive(text):
        """Check if text matches common false positive patterns"""
        for pattern in PiiPatterns.FALSE_POSITIVE_PATTERNS:
            if pattern.search(text):
                return True
        return False
    
    @staticmethod
    def _check_context(contexts, indicators):
        """
        Check if any of the contexts match the indicators.
        Returns True if context supports this PII type, False otherwise.
        """
        if not contexts:
            return False  # No context found, be conservative
        
        for context in contexts:
            # Normalize context
            context_normalized = re.sub(r'[^a-z0-9]', '_', context.lower())
            
            for indicator in indicators:
                if indicator in context_normalized:
                    return True
        
        return False

    @staticmethod
    def _luhn_check(number):
        digits = [int(d) for d in re.sub(r'\D', '', number)]
        if len(digits) < 13:
            return False
        total   = 0
        reverse = digits[::-1]
        for i, d in enumerate(reverse):
            if i % 2 == 1:
                d *= 2
                if d > 9:
                    d -= 9
            total += d
        return total % 10 == 0

    @staticmethod
    def _verhoeff_check(number):
        number = re.sub(r'[\s\-]', '', number)
        d = [
            [0,1,2,3,4,5,6,7,8,9],
            [1,2,3,4,0,6,7,8,9,5],
            [2,3,4,0,1,7,8,9,5,6],
            [3,4,0,1,2,8,9,5,6,7],
            [4,0,1,2,3,9,5,6,7,8],
            [5,9,8,7,6,0,4,3,2,1],
            [6,5,9,8,7,1,0,4,3,2],
            [7,6,5,9,8,2,1,0,4,3],
            [8,7,6,5,9,3,2,1,0,4],
            [9,8,7,6,5,4,3,2,1,0]
        ]
        p = [
            [0,1,2,3,4,5,6,7,8,9],
            [1,5,7,6,2,8,3,0,9,4],
            [5,8,0,3,7,9,6,1,4,2],
            [8,9,1,6,0,4,3,5,2,7],
            [9,4,5,3,1,2,6,8,7,0],
            [4,2,8,6,5,7,3,9,0,1],
            [2,7,9,3,8,0,6,4,1,5],
            [7,0,4,6,9,1,3,2,5,8]
        ]
        try:
            c = 0
            for i, ch in enumerate(reversed(number)):
                c = d[c][p[i % 8][int(ch)]]
            return c == 0
        except Exception:
            return False

    @classmethod
    def build(cls):
        patterns = []

        # 1. AADHAAR - Context-aware validation
        patterns.append({
            "name":       "Aadhaar Card Number",
            "severity":   "High",
            "confidence": "Certain",
            "context_type": "aadhaar",
            "pattern": re.compile(
                r'\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b'
            ),
            "validate_fn": lambda m, ctx: (
                cls._verhoeff_check(re.sub(r'[\s\-]', '', m)) and
                not cls._is_likely_false_positive(m) and
                not re.match(r'^[2-9]000', re.sub(r'[\s\-]', '', m))
            ),
            "description": (
                "An Aadhaar card number was found in the response with supporting context. "
                "Aadhaar is a 12-digit unique identity number issued by UIDAI. "
                "Exposure violates UIDAI guidelines and India's DPDP Act 2023."
            )
        })

        # 2. PAN CARD - Context-aware validation
        patterns.append({
            "name":       "PAN Card Number",
            "severity":   "High",
            "confidence": "Certain",
            "context_type": "pan",
            "pattern": re.compile(
                r'\b[A-Z]{3}[ABCFGHLJPTK][A-Z]\d{4}[A-Z]\b'
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "A PAN (Permanent Account Number) was detected with supporting context. "
                "Exposure may enable identity theft and violates DPDP Act 2023."
            )
        })

        # 3. INDIAN MOBILE - Context-aware validation
        patterns.append({
            "name":       "Indian Mobile Number",
            "severity":   "Medium",
            "confidence": "Firm",
            "context_type": "mobile",
            "pattern": re.compile(
                r'(?<!\d)(?:\+91[\s\-]?|91[\s\-]?|0)?[6-9]\d{9}(?!\d)'
            ),
            "validate_fn": lambda m, ctx: (
                len(re.sub(r'\D', '', m)) in (10, 12) and
                not cls._is_likely_false_positive(m) and
                not re.search(r'(\d)\1{7,}', re.sub(r'\D', '', m))
            ),
            "description": (
                "An Indian mobile phone number was detected with supporting context. "
                "Exposure of contact numbers violates user privacy and DPDP Act 2023."
            )
        })

        # 4. EMAIL ADDRESS - Context-aware validation
        patterns.append({
            "name":       "Email Address",
            "severity":   "Medium",
            "confidence": "Certain",
            "context_type": "email",
            "pattern": re.compile(
                r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'
            ),
            "validate_fn": lambda m, ctx: (
                '.' in m.split('@')[-1] and
                not m.endswith('.png') and
                not m.endswith('.jpg') and
                not m.endswith('.gif') and
                not m.endswith('.js') and
                not m.endswith('.css') and
                not re.match(
                    r'^(example|test|dummy|noreply|no-reply|sample|admin@admin|user@user)', m, re.I
                ) and
                not cls._is_likely_false_positive(m) and
                '@' in m and len(m.split('@')) == 2
            ),
            "description": (
                "An email address was exposed in the response with supporting context. "
                "Email addresses are personal data under GDPR and DPDP Act."
            )
        })

        # 5. CREDIT / DEBIT CARD - Context-aware validation
        patterns.append({
            "name":       "Credit/Debit Card Number",
            "severity":   "High",
            "confidence": "Certain",
            "context_type": "card",
            "pattern": re.compile(
                r'\b(?:'
                r'4\d{3}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}'
                r'|5[1-5]\d{2}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}'
                r'|3[47]\d{2}[\s\-]?\d{6}[\s\-]?\d{5}'
                r'|6(?:011|5\d{2})[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}'
                r')\b'
            ),
            "validate_fn": lambda m, ctx: (
                cls._luhn_check(m) and
                not cls._is_likely_false_positive(m) and
                not re.search(r'(\d)\1{11,}', re.sub(r'\D', '', m))
            ),
            "description": (
                "A credit or debit card number (Luhn-validated) was found with supporting context. "
                "This is a critical PCI-DSS violation."
            )
        })

        # 6. CVV / CVC - Context-aware validation
        patterns.append({
            "name":       "Card CVV/CVC",
            "severity":   "High",
            "confidence": "Firm",
            "context_type": "cvv",
            "pattern": re.compile(
                r'(?i)(?:cvv|cvc|cvv2|cvc2|security[\s_\-]?code)'
                r'[\s\-_:="\']*\s*\b\d{3,4}\b'
            ),
            "validate_fn": lambda m, ctx: (
                not cls._is_likely_false_positive(m) and
                re.search(r'\d{3,4}', m) is not None
            ),
            "description": (
                "A CVV/CVC security code was found with supporting context. "
                "CVV values must never be stored or transmitted (PCI-DSS 3)."
            )
        })

        # 7. BANK ACCOUNT - Context-aware validation
        patterns.append({
            "name":       "Bank Account Number",
            "severity":   "High",
            "confidence": "Firm",
            "context_type": "account",
            "pattern": re.compile(
                r'(?i)(?:account[\s_\-]?(?:no|number|num)?'
                r'|acc[\s_\-]?no|bank[\s_\-]?(?:acc|account))'
                r'[\s\-_:="\']*\s*(\d{9,18})'
            ),
            "validate_fn": lambda m, ctx: (
                not cls._is_likely_false_positive(m) and
                not re.search(r'(\d)\1{8,}', m)
            ),
            "description": (
                "A bank account number was detected with supporting context. "
                "Exposure may enable unauthorized fund transfers."
            )
        })

        # 8. IFSC CODE - Context-aware
        patterns.append({
            "name":       "IFSC Code",
            "severity":   "Low",
            "confidence": "Certain",
            "context_type": "ifsc",
            "pattern": re.compile(r'\b[A-Z]{4}0[A-Z0-9]{6}\b'),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "An IFSC code was detected with supporting context. "
                "Combined with an account number it enables fund transfers in India."
            )
        })

        # 9. UPI / VPA ID - Context-aware
        patterns.append({
            "name":       "UPI/VPA ID",
            "severity":   "Medium",
            "confidence": "Firm",
            "context_type": "upi",
            "pattern": re.compile(
                r'\b[A-Za-z0-9.\-_+]+@'
                r'(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|'
                r'upi|paytm|phonepe|gpay|apl|rapl|fbl|icici|'
                r'kotak|indus|aubank|dbs|rbl|sib|jkb)\b'
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "A UPI Virtual Payment Address (VPA) was detected with supporting context. "
                "UPI IDs are linked to bank accounts and phone numbers."
            )
        })

        # 10. PASSPORT - Context-aware
        patterns.append({
            "name":       "Passport Number",
            "severity":   "High",
            "confidence": "Firm",
            "context_type": "passport",
            "pattern": re.compile(r'\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b'),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "An Indian passport number was found with supporting context. "
                "Exposure can lead to identity fraud."
            )
        })

        # 11. DRIVING LICENCE - Context-aware
        patterns.append({
            "name":       "Driving Licence Number",
            "severity":   "High",
            "confidence": "Firm",
            "context_type": "license",
            "pattern": re.compile(
                r'\b[A-Z]{2}[\s\-]?\d{2}[\s\-]?\d{4}[\s\-]?\d{7}\b'
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "An Indian driving licence number was detected with supporting context."
            )
        })

        # 12. VOTER ID - Context-aware
        patterns.append({
            "name":       "Voter ID (EPIC Number)",
            "severity":   "High",
            "confidence": "Firm",
            "context_type": "voter",
            "pattern": re.compile(r'\b[A-Z]{3}\d{7}\b'),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "An Indian Voter ID (EPIC) number was detected with supporting context."
            )
        })

        # 13. GST NUMBER - Context-aware
        patterns.append({
            "name":       "GST Number",
            "severity":   "Medium",
            "confidence": "Certain",
            "context_type": "gst",
            "pattern": re.compile(
                r'\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b'
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "A GST registration number was detected with supporting context. "
                "Contains embedded PAN and state code."
            )
        })

        # 14. DATE OF BIRTH - Context-aware
        patterns.append({
            "name":       "Date of Birth",
            "severity":   "Medium",
            "confidence": "Tentative",
            "context_type": "dob",
            "pattern": re.compile(
                r'(?i)(?:dob|date[\s_\-]?of[\s_\-]?birth|birth[\s_\-]?date)'
                r'[\s\-_:="\']*\s*'
                r'(\d{1,2}[\-\/\.]\d{1,2}[\-\/\.]\d{2,4}'
                r'|\d{4}[\-\/\.]\d{1,2}[\-\/\.]\d{1,2})'
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "A date of birth was found with supporting context."
            )
        })

        # 15. PHYSICAL ADDRESS - Context-aware
        patterns.append({
            "name":       "Physical Address",
            "severity":   "Medium",
            "confidence": "Tentative",
            "context_type": "address",
            "pattern": re.compile(
                r'(?i)\d{1,5}[\s,]+(?:[A-Za-z0-9\s]+?)(?:'
                r'street|st\.|road|rd\.|avenue|ave\.|lane|ln\.'
                r'|nagar|colony|marg|sector|phase|block|plot|flat|'
                r'floor|building|bldg|society|layout|extension|extn|'
                r'cross|main|circle|chowk|bazaar|gali'
                r')[\s,]+[A-Za-z\s]{2,40}',
                re.UNICODE
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "A physical address pattern was detected with supporting context."
            )
        })

        # 16. INDIAN PIN CODE - Context-aware
        patterns.append({
            "name":       "Indian PIN Code",
            "severity":   "Low",
            "confidence": "Tentative",
            "context_type": "pincode",
            "pattern": re.compile(
                r'(?i)(?:pin[\s_\-]?(?:code)?|postal[\s_\-]?code|pincode)'
                r'[\s\-_:="\']*\s*([1-9]\d{5})'
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "An Indian postal PIN code was found with supporting context."
            )
        })

        # 17. FULL NAME - Context-aware validation
        patterns.append({
            "name":       "Full Name",
            "severity":   "Medium",
            "confidence": "Tentative",
            "context_type": "name",
            "pattern": re.compile(
                r'(?i)"(?:full_?name|customer_?name|user_?name|'
                r'first_?name|last_?name|fname|lname|'
                r'billing_?name|shipping_?name|display_?name|name)'
                r'"\s*:\s*"([A-Za-z][A-Za-z\s\.]{2,60})"'
            ),
            "validate_fn": lambda m, ctx: (
                len(m.split()) >= 2 and
                not re.match(
                    r'^(admin|user|test|null|none|example|n/?a|unknown|guest)', m, re.I
                ) and
                not cls._is_likely_false_positive(m)
            ),
            "description": (
                "A customer full name was found with supporting context."
            )
        })

        # 18. SESSION / AUTH TOKEN - Context-aware
        patterns.append({
            "name":       "Session/Auth Token in Body",
            "severity":   "High",
            "confidence": "Firm",
            "context_type": "token",
            "pattern": re.compile(
                r'(?i)(?:session_?(?:id|token)|auth_?token|'
                r'access_?token|bearer[\s_]?token|api_?(?:key|token)|'
                r'secret_?(?:key|token))'
                r'[\s\-_:="\']+([A-Za-z0-9\-_.~+/]{32,500})'
            ),
            "validate_fn": lambda m, ctx: (
                not re.match(
                    r'^(null|undefined|true|false|none|example|your|insert)', m, re.I
                ) and
                not cls._is_likely_false_positive(m) and
                len(m) >= 32
            ),
            "description": (
                "A session or authentication token was found with supporting context. "
                "Exposure enables session hijacking."
            )
        })

        # 19. IMEI - Context-aware
        patterns.append({
            "name":       "IMEI Number",
            "severity":   "Medium",
            "confidence": "Tentative",
            "context_type": "imei",
            "pattern": re.compile(
                r'(?i)(?:imei|device[\s_\-]?id)'
                r'[\s\-_:="\']*\s*(\d{15})'
            ),
            "validate_fn": lambda m, ctx: (
                cls._luhn_check(re.sub(r'\D', '', m)) and
                not cls._is_likely_false_positive(m)
            ),
            "description": (
                "A device IMEI number was detected with supporting context. "
                "IMEI numbers uniquely identify mobile devices and are classified as PII."
            )
        })

        # 20. GPS COORDINATES - Context-aware
        patterns.append({
            "name":       "GPS Coordinates",
            "severity":   "Medium",
            "confidence": "Firm",
            "context_type": "gps",
            "pattern": re.compile(
                r'(?i)(?:"lat(?:itude)?"\s*:\s*|"lng"\s*:\s*|'
                r'"lon(?:gitude)?"\s*:\s*)?'
                r'\b(?:[+-]?(?:[1-8]?\d(?:\.\d{4,})|90(?:\.0+)?))'
                r'\s*[,\s]\s*'
                r'(?:[+-]?(?:1[0-7]\d(?:\.\d{4,})'
                r'|[1-9]?\d(?:\.\d{4,})|180(?:\.0+)?))\b'
            ),
            "validate_fn": lambda m, ctx: not cls._is_likely_false_positive(m),
            "description": (
                "GPS latitude/longitude coordinates were found with supporting context. "
                "Reveals precise physical location (GDPR Article 9)."
            )
        })

        return patterns


# =============================================================================
#  Context-Aware PiiDetector
# =============================================================================

class PiiDetector(object):

    def __init__(self, patterns):
        self._patterns = patterns

    def scan(self, text):
        """
        Scan text against all PII patterns with context awareness.
        Returns list of finding dicts with name, severity, confidence,
        description, and matches [(start, end, matched_text, context), ...].
        """
        findings = []

        for pdef in self._patterns:
            raw_matches = list(pdef["pattern"].finditer(text))
            if not raw_matches:
                continue

            validate      = pdef.get("validate_fn")
            context_type  = pdef.get("context_type")
            valid_matches = []

            for m in raw_matches:
                try:
                    value = m.group(1)
                except IndexError:
                    value = m.group(0)

                if not value:
                    continue
                
                # Extract context around this match
                position = m.start()
                contexts = ContextExtractor.get_context(text, position)
                
                # Check if context supports this PII type
                if context_type:
                    context_indicators = PiiPatterns.CONTEXT_INDICATORS.get(context_type, [])
                    
                    # For high-severity items, require context match
                    if pdef["severity"] == "High":
                        if not PiiPatterns._check_context(contexts, context_indicators):
                            continue  # Skip if no supporting context
                    
                    # For medium/low severity, context increases confidence
                    # but we still report if pattern is strong enough

                # Validate the value
                if validate:
                    try:
                        if not validate(value, contexts):
                            continue
                    except TypeError:
                        # Handle old-style validators that don't accept context
                        try:
                            if not validate(value):
                                continue
                        except Exception:
                            continue
                    except Exception:
                        continue

                context_str = ", ".join(contexts) if contexts else "no_context"
                valid_matches.append((m.start(), m.end(), m.group(0), context_str))

            if valid_matches:
                findings.append({
                    "name":        pdef["name"],
                    "severity":    pdef["severity"],
                    "confidence":  pdef["confidence"],
                    "description": pdef["description"],
                    "matches":     valid_matches
                })

        return findings


# =============================================================================
#  PiiIssue -- implements IScanIssue
# =============================================================================

class PiiIssue(IScanIssue):

    _BACKGROUND = (
        "<p><b>What is PII?</b></p>"
        "<p>Personally Identifiable Information (PII) is any data that can "
        "identify a specific individual. Exposure violates multiple privacy "
        "regulations.</p>"
        "<p><b>Regulations:</b></p>"
        "<ul>"
        "<li>DPDP Act 2023 (India)</li>"
        "<li>GDPR Articles 5, 9, 32 (EU/UK)</li>"
        "<li>PCI-DSS v4.0 Requirements 3, 4</li>"
        "<li>UIDAI Aadhaar Guidelines</li>"
        "<li>RBI Data Localisation Directions</li>"
        "<li>CCPA Section 1798 (California)</li>"
        "</ul>"
    )

    _REMEDIATION = (
        "<p><b>Remediation:</b></p>"
        "<ul>"
        "<li>Mask or truncate sensitive fields (e.g. last 4 digits only).</li>"
        "<li>Apply field-level encryption for PII at rest and in transit.</li>"
        "<li>Use RBAC to restrict which consumers receive full PII fields.</li>"
        "<li>Data minimisation: return only fields strictly required.</li>"
        "<li>Log PII field access and alert on anomalous patterns.</li>"
        "<li>Enforce TLS 1.2+ on all PII-serving endpoints.</li>"
        "</ul>"
    )

    def __init__(self, http_service, url, request_response,
                 pii_name, severity, confidence, detail):
        self._service    = http_service
        self._url        = url
        self._rr         = [request_response]
        self._name       = "PII Disclosure ({})".format(pii_name)
        self._severity   = severity
        self._confidence = confidence
        self._detail     = detail

    def getUrl(self):                   return self._url
    def getIssueName(self):             return self._name
    def getIssueType(self):             return 0x08000000
    def getSeverity(self):              return self._severity
    def getConfidence(self):            return self._confidence
    def getIssueBackground(self):       return self._BACKGROUND
    def getRemediationBackground(self): return self._REMEDIATION
    def getIssueDetail(self):           return self._detail
    def getRemediationDetail(self):     return None
    def getHttpMessages(self):          return self._rr
    def getHttpService(self):           return self._service


# =============================================================================
#  DedupStore
# =============================================================================

class DedupStore(object):

    def __init__(self):
        self._seen = set()
        self._log  = []
        self._lock = threading.Lock()

    def is_new(self, url, pii_name, snippet):
        key = "{}|{}|{}".format(url, pii_name, (snippet or "")[:50])
        with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            return True

    def record(self, url, pii_name, severity, snippet, source, context, in_scope):
        with self._lock:
            self._log.append({
                "time":     time.strftime("%H:%M:%S"),
                "url":      url,
                "pii":      pii_name,
                "severity": severity,
                "snippet":  (snippet or "")[:80],
                "source":   source,
                "context":  context,
                "in_scope": in_scope
            })

    def get_log(self):
        with self._lock:
            return list(self._log)

    def clear(self):
        with self._lock:
            self._seen.clear()
            self._log = []


# =============================================================================
#  HistoryScanner with Start/Stop control and In-Scope filtering
# =============================================================================

class HistoryScanner(object):

    def __init__(self, callbacks, helpers,
                 detector, dedup, ui_ref, log_fn, err_fn):
        self._callbacks = callbacks
        self._helpers   = helpers
        self._detector  = detector
        self._dedup     = dedup
        self._ui        = ui_ref
        self._log       = log_fn
        self._err       = err_fn
        self._running   = False
        self._stop_requested = False
        self._lock      = threading.Lock()

    def is_running(self):
        with self._lock:
            return self._running

    def stop(self):
        """Request the scanner to stop"""
        with self._lock:
            self._stop_requested = True
            self._log("[PII-Scanner] Stop requested...")

    def scan_all(self, in_scope_only=False):
        """
        Full scan of proxy HTTP history.
        Runs on a background daemon thread.
        Injects PiiIssue objects into Target -> Site Map via
        callbacks.addScanIssue().
        
        Args:
            in_scope_only: If True, only scan URLs that are in Burp's target scope
        """
        with self._lock:
            if self._running:
                self._log("[PII-Scanner] Scan already in progress.")
                return
            self._running = True
            self._stop_requested = False

        try:
            history = self._callbacks.getProxyHistory()
            total   = len(history)

            scope_msg = " (in-scope only)" if in_scope_only else ""
            self._log(
                "[PII-Scanner] Starting context-aware history scan{}: {} entries.".format(
                    scope_msg, total
                )
            )
            self._ui.set_progress(0, total, "Scanning history with context awareness{}...".format(scope_msg))

            found   = 0
            skipped = 0
            out_of_scope = 0

            for idx, entry in enumerate(history):
                # Check for stop request
                with self._lock:
                    if self._stop_requested:
                        self._log("[PII-Scanner] Scan stopped by user.")
                        self._ui.set_progress(
                            idx, total, "Scan stopped at {}/{}".format(idx, total)
                        )
                        break

                try:
                    # Check if URL is in scope if filtering is enabled
                    url = entry.getUrl()
                    if in_scope_only and not self._callbacks.isInScope(url):
                        out_of_scope += 1
                        self._ui.set_progress(idx + 1, total, None)
                        continue

                    resp_raw = entry.getResponse()

                    if resp_raw is None:
                        skipped += 1
                        self._ui.set_progress(idx + 1, total, None)
                        continue

                    resp_str = safe_bytes_to_str(resp_raw)
                    if not resp_str.strip():
                        skipped += 1
                        self._ui.set_progress(idx + 1, total, None)
                        continue

                    url_str = str(url)
                    svc     = entry.getHttpService()
                    is_in_scope = self._callbacks.isInScope(url)
                    
                    issues = self._analyse(
                        entry, resp_str, url_str, svc, source="HTTP History", in_scope=is_in_scope
                    )
                    found += len(issues)

                    for issue in issues:
                        try:
                            self._callbacks.addScanIssue(issue)
                        except Exception as add_err:
                            self._err(
                                "[PII-Scanner] addScanIssue error: {}".format(
                                    str(add_err)
                                )
                            )

                except Exception as entry_err:
                    self._err(
                        "[PII-Scanner] Entry #{} error: {}".format(
                            idx, str(entry_err)
                        )
                    )
                    skipped += 1

                self._ui.set_progress(idx + 1, total, None)

            summary = (
                "Scan complete: {} entries, {} issues raised, "
                "{} skipped".format(total, found, skipped)
            )
            if in_scope_only:
                summary += ", {} out-of-scope".format(out_of_scope)
            
            self._log("[PII-Scanner] {}".format(summary))
            self._ui.set_progress(
                total, total,
                "Done: {} entries, {} issues found".format(total, found)
            )

        except Exception as e:
            self._err(
                "[PII-Scanner] scan_all error: {}".format(str(e))
            )
            self._ui.set_progress(0, 0, "Scan error: {}".format(str(e)))
        finally:
            with self._lock:
                self._running = False
                self._stop_requested = False

    def _analyse(self, request_response, resp_str, url, svc, source, in_scope=True):
        """
        Run context-aware PII detector, build highlighted PiiIssue objects.
        Returns list of PiiIssue ready for addScanIssue().
        """
        findings = self._detector.scan(resp_str)
        issues   = []

        for finding in findings:
            pii_name    = finding["name"]
            severity    = finding["severity"]
            confidence  = finding["confidence"]
            matches     = finding["matches"]
            description = finding["description"]

            if not matches:
                continue

            snippet = matches[0][2] if matches else ""
            context = matches[0][3] if len(matches[0]) > 3 else "no_context"

            if not self._dedup.is_new(url, pii_name, snippet):
                continue

            sample_vals = []
            contexts_found = []
            for m in matches[:5]:
                val = m[2][:80]
                ctx = m[3] if len(m) > 3 else "no_context"
                sample_vals.append(val)
                contexts_found.append(ctx)
            
            sample_vals = list(set(sample_vals))
            contexts_found = list(set(contexts_found))
            
            scope_indicator = "[IN-SCOPE]" if in_scope else "[OUT-OF-SCOPE]"
            
            detail = (
                "<p><b>PII Type:</b> {}</p>"
                "<p><b>Source:</b> {}</p>"
                "<p><b>Scope:</b> {}</p>"
                "<p><b>URL:</b> {}</p>"
                "<p><b>Occurrences:</b> {}</p>"
                "<p><b>Detected Context/Field Names:</b> <code>{}</code></p>"
                "<p><b>Sample matched values:</b><br>"
                "<code>{}</code></p>"
                "<p>{}</p>"
            ).format(
                pii_name,
                source,
                scope_indicator,
                url,
                len(matches),
                ", ".join(contexts_found),
                "<br>".join(sample_vals),
                description
            )

            # Build match list without context for highlighting
            highlight_matches = [(m[0], m[1], m[2]) for m in matches]
            marked_rr = self._apply_highlights(request_response, highlight_matches)

            issue = PiiIssue(
                http_service     = svc,
                url              = request_response.getUrl(),
                request_response = marked_rr,
                pii_name         = pii_name,
                severity         = severity,
                confidence       = confidence,
                detail           = detail
            )
            issues.append(issue)
            self._dedup.record(url, pii_name, severity, snippet, source, context, in_scope)
            self._log(
                "[PII-Scanner] Found: {} at {} ({} match(es), context: {}) {}".format(
                    pii_name, url, len(matches), context, scope_indicator
                )
            )

        return issues

    def _apply_highlights(self, base_rr, matches):
        """Apply response highlights using Burp's applyMarkers()"""
        try:
            marker_list = ArrayList()

            for (start, end, _) in matches:
                int_array = jarray([start, end], 'i')
                marker_list.add(int_array)

            return self._callbacks.applyMarkers(
                base_rr,
                None,
                marker_list
            )

        except Exception as e:
            self._err(
                "[PII-Scanner] _apply_highlights error: {}".format(str(e))
            )
            return base_rr


# =============================================================================
#  BurpExtender -- Main entry point with enhanced UI and In-Scope option
# =============================================================================

class BurpExtender(IBurpExtender, IScannerCheck, IHttpListener, ITab):

    EXTENSION_NAME = "PII Disclosure Scanner (Context-Aware)"

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers   = callbacks.getHelpers()
        self._log       = callbacks.printOutput
        self._err       = callbacks.printError

        callbacks.setExtensionName(self.EXTENSION_NAME)

        self._patterns = PiiPatterns.build()
        self._detector = PiiDetector(self._patterns)
        self._dedup    = DedupStore()

        # Build UI before HistoryScanner
        self._build_ui()
        callbacks.addSuiteTab(self)

        self._history_scanner = HistoryScanner(
            callbacks = callbacks,
            helpers   = self._helpers,
            detector  = self._detector,
            dedup     = self._dedup,
            ui_ref    = self,
            log_fn    = self._log,
            err_fn    = self._err
        )

        callbacks.registerScannerCheck(self)
        callbacks.registerHttpListener(self)

        self._log(
            "[PII-Scanner] Loaded. {} context-aware patterns active. "
            "Use Start button to begin scanning.".format(len(self._patterns))
        )

    # =========================================================================
    #  IScannerCheck
    # =========================================================================

    def doPassiveScan(self, base_request_response):
        try:
            # Passive scan respects in-scope for live traffic
            url = base_request_response.getUrl()
            if self._in_scope_checkbox.isSelected() and not self._callbacks.isInScope(url):
                return None
            return self._run_scan(base_request_response, "Passive Scan")
        except Exception as e:
            self._err("[PII-Scanner] doPassiveScan: {}".format(str(e)))
            return None

    def doActiveScan(self, base_request_response, insertion_point):
        try:
            # Active scan respects in-scope for live traffic
            url = base_request_response.getUrl()
            if self._in_scope_checkbox.isSelected() and not self._callbacks.isInScope(url):
                return None
            return self._run_scan(base_request_response, "Active Scan")
        except Exception as e:
            self._err("[PII-Scanner] doActiveScan: {}".format(str(e)))
            return None

    def consolidateDuplicateIssues(self, existing_issue, new_issue):
        if (existing_issue.getIssueName() == new_issue.getIssueName() and
                str(existing_issue.getUrl()) == str(new_issue.getUrl())):
            return -1
        return 0

    # =========================================================================
    #  IHttpListener
    # =========================================================================

    def processHttpMessage(self, tool_flag, is_request, message_info):
        if is_request:
            return
        try:
            # Live traffic respects in-scope setting
            url = message_info.getUrl()
            if self._in_scope_checkbox.isSelected() and not self._callbacks.isInScope(url):
                return
            
            issues = self._run_scan(message_info, "Live Traffic")
            if issues:
                for issue in issues:
                    self._callbacks.addScanIssue(issue)
                self._refresh_table()
        except Exception as e:
            self._err(
                "[PII-Scanner] processHttpMessage: {}".format(str(e))
            )

    # =========================================================================
    #  ITab
    # =========================================================================

    def getTabCaption(self):
        return "PII Scanner Advanced"

    def getUiComponent(self):
        return self._root_panel

    # =========================================================================
    #  Shared scan dispatcher
    # =========================================================================

    def _run_scan(self, request_response, source):
        resp_raw = request_response.getResponse()
        resp_str = safe_bytes_to_str(resp_raw)

        if not resp_str.strip():
            return None

        url    = str(request_response.getUrl())
        svc    = request_response.getHttpService()
        is_in_scope = self._callbacks.isInScope(request_response.getUrl())
        
        issues = self._history_scanner._analyse(
            request_response, resp_str, url, svc, source, in_scope=is_in_scope
        )

        if issues:
            self._refresh_table()
            return issues

        return None

    # =========================================================================
    #  History scan control
    # =========================================================================

    def _start_history_scan(self):
        if self._history_scanner.is_running():
            self._log("[PII-Scanner] Scan already in progress.")
            return
        
        in_scope_only = self._in_scope_checkbox.isSelected()
        
        t = threading.Thread(
            target=lambda: self._history_scanner.scan_all(in_scope_only=in_scope_only),
            name="PII-HistoryScan"
        )
        t.daemon = True
        t.start()

    def _stop_history_scan(self):
        self._history_scanner.stop()

    # =========================================================================
    #  Progress callback
    # =========================================================================

    def set_progress(self, current, total, message):
        ext = self

        class R(Runnable):
            def run(self):
                if total > 0:
                    ext._progress_bar.setMaximum(total)
                    ext._progress_bar.setValue(current)
                    pct = int(current * 100.0 / total) if total > 0 else 0
                    ext._progress_bar.setString(
                        "{}/{} ({}%)".format(current, total, pct)
                    )
                if message:
                    ext._progress_label.setText(message)
                ext._refresh_table_edt()

        SwingUtilities.invokeLater(R())

    # =========================================================================
    #  Enhanced Swing UI with filtering, sorting, and in-scope option
    # =========================================================================

    def _build_ui(self):
        done = threading.Event()
        ext  = self

        class Build(Runnable):
            def run(self):
                ext._build_ui_on_edt()
                done.set()

        SwingUtilities.invokeLater(Build())
        done.wait(timeout=5)

    def _build_ui_on_edt(self):
        self._root_panel = JPanel(BorderLayout(8, 8))
        self._root_panel.setBorder(
            BorderFactory.createEmptyBorder(10, 10, 10, 10)
        )

        # Header
        header = JPanel(BorderLayout(4, 4))
        title  = JLabel("PII Disclosure Scanner (Context-Aware)")
        title.setFont(title.getFont().deriveFont(Font.BOLD, 16.0))
        title.setForeground(Color(30, 30, 120))

        subtitle = JLabel(
            "Context-aware detection using field names, headers, and patterns. "
            "Detects Aadhaar, PAN, Phone, Email, Cards, Passport, and more with minimal false positives."
        )
        subtitle.setFont(subtitle.getFont().deriveFont(Font.PLAIN, 11.0))
        subtitle.setForeground(Color.DARK_GRAY)

        header.add(title,    BorderLayout.NORTH)
        header.add(subtitle, BorderLayout.SOUTH)
        self._root_panel.add(header, BorderLayout.NORTH)

        # Centre
        center = JPanel(BorderLayout(6, 6))

        # Progress
        prog_panel = JPanel(BorderLayout(6, 4))
        prog_panel.setBorder(
            BorderFactory.createTitledBorder("HTTP History Scan Progress")
        )

        self._progress_bar = JProgressBar(0, 100)
        self._progress_bar.setStringPainted(True)
        self._progress_bar.setString("Ready to start...")
        self._progress_bar.setPreferredSize(Dimension(600, 22))

        self._progress_label = JLabel(
            "Click 'Start Scan' to begin context-aware scanning of HTTP history."
        )
        self._progress_label.setFont(
            self._progress_label.getFont().deriveFont(Font.PLAIN, 11.0)
        )

        prog_panel.add(self._progress_bar,   BorderLayout.NORTH)
        prog_panel.add(self._progress_label, BorderLayout.SOUTH)
        center.add(prog_panel, BorderLayout.NORTH)

        # Filter and Stats Panel
        filter_panel = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        filter_panel.setBorder(BorderFactory.createTitledBorder("Filters & Stats"))

        # Severity filter
        filter_panel.add(JLabel("Severity:"))
        self._severity_filter = JComboBox(
            ["All", "High", "Medium", "Low"]
        )
        self._severity_filter.addActionListener(lambda e: self._apply_filters())
        filter_panel.add(self._severity_filter)

        # PII Type filter
        filter_panel.add(Box.createHorizontalStrut(12))
        filter_panel.add(JLabel("PII Type:"))
        self._pii_filter = JComboBox(["All"])
        self._pii_filter.addActionListener(lambda e: self._apply_filters())
        filter_panel.add(self._pii_filter)

        # Scope filter
        filter_panel.add(Box.createHorizontalStrut(12))
        filter_panel.add(JLabel("Scope:"))
        self._scope_filter = JComboBox(["All", "In-Scope", "Out-of-Scope"])
        self._scope_filter.addActionListener(lambda e: self._apply_filters())
        filter_panel.add(self._scope_filter)

        # Search box
        filter_panel.add(Box.createHorizontalStrut(12))
        filter_panel.add(JLabel("Search URL:"))
        self._search_field = JTextField(15)
        self._search_field.addActionListener(lambda e: self._apply_filters())
        filter_panel.add(self._search_field)

        # Search button
        search_btn = JButton("Filter")
        search_btn.addActionListener(lambda e: self._apply_filters())
        filter_panel.add(search_btn)

        # Clear filters
        clear_filter_btn = JButton("Clear Filters")
        clear_filter_btn.addActionListener(lambda e: self._clear_filters())
        filter_panel.add(clear_filter_btn)

        # Stats
        filter_panel.add(Box.createHorizontalStrut(20))
        self._stats_label = JLabel(
            "Patterns: {}  |  Issues: 0".format(len(self._patterns))
        )
        self._stats_label.setFont(
            self._stats_label.getFont().deriveFont(Font.BOLD, 11.0)
        )
        self._stats_label.setForeground(Color(0, 100, 180))
        filter_panel.add(self._stats_label)

        center.add(filter_panel, BorderLayout.CENTER)

        # Table with sorting and context column
        cols = ["Time", "Source", "Scope", "URL", "PII Type", "Severity", "Context", "Snippet"]
        self._table_model = DefaultTableModel(cols, 0)
        self._table       = JTable(self._table_model)
        
        # Enable table sorting
        self._table_sorter = TableRowSorter(self._table_model)
        self._table.setRowSorter(self._table_sorter)
        
        self._table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN)
        self._table.getColumnModel().getColumn(0).setPreferredWidth(65)   # Time
        self._table.getColumnModel().getColumn(1).setPreferredWidth(100)  # Source
        self._table.getColumnModel().getColumn(2).setPreferredWidth(80)   # Scope
        self._table.getColumnModel().getColumn(3).setPreferredWidth(200)  # URL
        self._table.getColumnModel().getColumn(4).setPreferredWidth(150)  # PII Type
        self._table.getColumnModel().getColumn(5).setPreferredWidth(65)   # Severity
        self._table.getColumnModel().getColumn(6).setPreferredWidth(130)  # Context
        self._table.getColumnModel().getColumn(7).setPreferredWidth(180)  # Snippet
        self._table.setFillsViewportHeight(True)
        self._table.setFont(Font(Font.MONOSPACED, Font.PLAIN, 11))
        self._table.setRowHeight(18)

        table_panel = JPanel(BorderLayout(4, 4))
        table_panel.setBorder(
            BorderFactory.createTitledBorder(
                "PII Findings with Context (Click column headers to sort)"
            )
        )
        table_panel.add(JScrollPane(self._table), BorderLayout.CENTER)
        
        # Combine filter and table panels
        combined = JPanel(BorderLayout(4, 4))
        combined.add(filter_panel, BorderLayout.NORTH)
        combined.add(table_panel, BorderLayout.CENTER)
        center.add(combined, BorderLayout.SOUTH)
        
        self._root_panel.add(center, BorderLayout.CENTER)

        # Control Buttons
        btns = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))

        # In-Scope checkbox
        self._in_scope_checkbox = JCheckBox("Scan In-Scope Only", False)
        self._in_scope_checkbox.setToolTipText(
            "When enabled, only URLs in Burp's target scope will be scanned"
        )
        btns.add(self._in_scope_checkbox)
        btns.add(Box.createHorizontalStrut(12))

        # Start button
        self._start_btn = JButton("Start Scan")
        self._start_btn.setBackground(Color(34, 139, 34))
        self._start_btn.setForeground(Color.WHITE)
        self._start_btn.setFont(self._start_btn.getFont().deriveFont(Font.BOLD))
        self._start_btn.addActionListener(lambda e: self._on_start())

        # Stop button
        self._stop_btn = JButton("Stop Scan")
        self._stop_btn.setBackground(Color(220, 20, 60))
        self._stop_btn.setForeground(Color.WHITE)
        self._stop_btn.setFont(self._stop_btn.getFont().deriveFont(Font.BOLD))
        self._stop_btn.setEnabled(False)
        self._stop_btn.addActionListener(lambda e: self._on_stop())

        clear_btn = JButton("Clear Log")
        clear_btn.addActionListener(lambda e: self._on_clear())

        export_btn = JButton("Export Results")
        export_btn.addActionListener(lambda e: self._on_export())

        coverage = JLabel(
            "Coverage: Passive + Active + History + Proxy + Repeater + Intruder | Context-Aware Analysis"
        )
        coverage.setFont(coverage.getFont().deriveFont(Font.ITALIC, 10.0))
        coverage.setForeground(Color(0, 120, 0))

        btns.add(self._start_btn)
        btns.add(self._stop_btn)
        btns.add(Box.createHorizontalStrut(8))
        btns.add(JSeparator(SwingConstants.VERTICAL))
        btns.add(Box.createHorizontalStrut(8))
        btns.add(clear_btn)
        btns.add(export_btn)
        btns.add(Box.createHorizontalStrut(12))
        btns.add(coverage)
        self._root_panel.add(btns, BorderLayout.SOUTH)

    # =========================================================================
    #  Button handlers
    # =========================================================================

    def _on_start(self):
        self._start_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._in_scope_checkbox.setEnabled(False)  # Lock during scan
        self._start_history_scan()

    def _on_stop(self):
        self._stop_history_scan()
        self._start_btn.setEnabled(True)
        self._stop_btn.setEnabled(False)
        self._in_scope_checkbox.setEnabled(True)

    def _on_clear(self):
        ext = self

        class R(Runnable):
            def run(self):
                ext._table_model.setRowCount(0)
                ext._stats_label.setText(
                    "Patterns: {}  |  Issues: 0".format(
                        len(ext._patterns)
                    )
                )
                ext._pii_filter.removeAllItems()
                ext._pii_filter.addItem("All")

        SwingUtilities.invokeLater(R())
        self._dedup.clear()

    def _on_export(self):
        """Export results to console"""
        log = self._dedup.get_log()
        self._log("\n" + "="*100)
        self._log("PII Scanner Advanced CONTEXT-AWARE EXPORT - {} findings".format(len(log)))
        self._log("="*100)
        for i, entry in enumerate(log, 1):
            scope_str = "[IN-SCOPE]" if entry.get("in_scope", False) else "[OUT-OF-SCOPE]"
            self._log("{}. [{}] {} {} - {} ({}) | Context: {} | URL: {}".format(
                i, entry["time"], scope_str, entry["pii"], entry["severity"],
                entry["source"], entry.get("context", "N/A"), entry["url"]
            ))
        self._log("="*100 + "\n")

    def _apply_filters(self):
        """Apply filters to table"""
        ext = self
        
        class R(Runnable):
            def run(self):
                filters = []
                
                # Severity filter
                severity = str(ext._severity_filter.getSelectedItem())
                if severity != "All":
                    filters.append(RowFilter.regexFilter(severity, 5))
                
                # PII Type filter
                pii_type = str(ext._pii_filter.getSelectedItem())
                if pii_type != "All":
                    filters.append(RowFilter.regexFilter(pii_type, 4))
                
                # Scope filter
                scope = str(ext._scope_filter.getSelectedItem())
                if scope == "In-Scope":
                    filters.append(RowFilter.regexFilter("Yes", 2))
                elif scope == "Out-of-Scope":
                    filters.append(RowFilter.regexFilter("No", 2))
                
                # URL search
                search_text = ext._search_field.getText().strip()
                if search_text:
                    filters.append(RowFilter.regexFilter("(?i)" + search_text, 3))
                
                if filters:
                    combined = RowFilter.andFilter(filters)
                    ext._table_sorter.setRowFilter(combined)
                else:
                    ext._table_sorter.setRowFilter(None)
        
        SwingUtilities.invokeLater(R())

    def _clear_filters(self):
        """Clear all filters"""
        ext = self
        
        class R(Runnable):
            def run(self):
                ext._severity_filter.setSelectedIndex(0)
                ext._pii_filter.setSelectedIndex(0)
                ext._scope_filter.setSelectedIndex(0)
                ext._search_field.setText("")
                ext._table_sorter.setRowFilter(None)
        
        SwingUtilities.invokeLater(R())

    def _refresh_table(self):
        ext = self

        class R(Runnable):
            def run(self):
                ext._refresh_table_edt()

        SwingUtilities.invokeLater(R())

    def _refresh_table_edt(self):
        log = self._dedup.get_log()
        
        # Update PII filter dropdown with unique types
        current_types = set()
        for entry in log:
            current_types.add(entry["pii"])
        
        # Update PII filter if new types found
        current_filter_items = [
            str(self._pii_filter.getItemAt(i)) 
            for i in range(self._pii_filter.getItemCount())
        ]
        
        for pii_type in sorted(current_types):
            if pii_type not in current_filter_items:
                self._pii_filter.addItem(pii_type)
        
        # Update table
        self._table_model.setRowCount(0)
        for entry in log:
            scope_display = "Yes" if entry.get("in_scope", False) else "No"
            self._table_model.addRow([
                entry["time"],
                entry["source"],
                scope_display,
                entry["url"],
                entry["pii"],
                entry["severity"],
                entry.get("context", "N/A"),
                entry["snippet"]
            ])
        
        # Update stats
        severity_counts = {"High": 0, "Medium": 0, "Low": 0}
        in_scope_count = 0
        for entry in log:
            if entry["severity"] in severity_counts:
                severity_counts[entry["severity"]] += 1
            if entry.get("in_scope", False):
                in_scope_count += 1
        
        self._stats_label.setText(
            "Patterns: {}  |  Issues: {}  (High: {}, Medium: {}, Low: {})  |  In-Scope: {}".format(
                len(self._patterns), 
                len(log),
                severity_counts["High"],
                severity_counts["Medium"],
                severity_counts["Low"],
                in_scope_count
            )
        )