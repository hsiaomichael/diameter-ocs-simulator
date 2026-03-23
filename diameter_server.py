#!/usr/bin/env python3
"""
Diameter Server (RFC 6733 / 3GPP TS 32.299)
============================================
Supports:
  - CER / CEA  (Capabilities-Exchange)
  - DWR / DWA  (Device-Watchdog)
  - DPR / DPA  (Disconnect-Peer)
  - CCR / CCA  (Credit-Control: INITIAL, UPDATE, TERMINATION)

Features:
  - Rich AVP logging (all fields decoded, hex-dumped for unknowns)
  - Configurable CCR error injection (by MSISDN / session-pattern / req-type)
  - Thread-per-client TCP server
  - In-memory session store with balance tracking


Pure Python - stdlib only, no third-party libraries required.

Usage:
  python3 diameter_server.py              # normal server mode
"""

import socket
import struct
import threading
import time
import logging
import traceback
import re
import sys
from datetime import datetime, timezone

# ============================================================================
# Logging setup  -  coloured, aligned
# ============================================================================

class _ColourFormatter(logging.Formatter):
    _COLOURS = {
        logging.DEBUG:    "\033[37m",
        logging.INFO:     "\033[36m",
        logging.WARNING:  "\033[33m",
        logging.ERROR:    "\033[31m",
        logging.CRITICAL: "\033[35m",
    }
    _RESET = "\033[0m"

    def format(self, record):
        colour = self._COLOURS.get(record.levelno, "")
        record.levelname = f"{colour}{record.levelname:<8}{self._RESET}"
        return super().format(record)

_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(_ColourFormatter(
    fmt="%(asctime)s %(levelname)s %(message)s",
    datefmt="%H:%M:%S"
))
logging.basicConfig(level=logging.INFO, handlers=[_handler])
log = logging.getLogger("diameter")


# ============================================================================
# Server identity
# ============================================================================

SERVER_HOST  = "10.1.22.33"
SERVER_PORT  = 3868
ORIGIN_HOST  = "smsc.test.com"
ORIGIN_REALM = "acision.com"
PRODUCT_NAME = "PythonDiamSrv"
VENDOR_ID    = 193   # 
AUTH_APP_ID  = 4     # Diameter Credit-Control


# ============================================================================
# Diameter constants
# ============================================================================

CMD_CER = 257
CMD_DWR = 280
CMD_DPR = 282
CMD_CCR = 272

FLAG_REQUEST   = 0x80
FLAG_PROXYABLE = 0x40
FLAG_ERROR     = 0x20

CC_REQ_NAMES = {1: "INITIAL", 2: "UPDATE", 3: "TERMINATION", 4: "EVENT"}

RC = {
    "SUCCESS":               2001,
    "MULTI_ROUND_AUTH":      1001,
    "CREDIT_LIMIT_REACHED":  4012,
    "USER_UNKNOWN":          5030,
    "UNABLE_TO_COMPLY":      5012,
    "INVALID_AVP_VALUE":     5004,
    "RATING_FAILED":         5031,
    "OUT_OF_SPACE":          4013,
    "AUTHORIZATION_REJECTED":5003,
}
RC_NAMES = {v: k for k, v in RC.items()}


# ============================================================================
# AVP metadata  - (name, decode_type)
# decode_type: str | uint32 | uint64 | int32 | int64 | ipv4 | grouped | time | hex
# ============================================================================

_AVP_META = {
    1:   ("User-Name",                       "str"),
    25:  ("Class",                           "hex"),
    27:  ("Session-Timeout",                 "uint32"),
    44:  ("Accounting-Session-Id",           "str"),
    55:  ("Event-Timestamp",                 "time"),
    85:  ("Acct-Interim-Interval",           "uint32"),
    257: ("Host-IP-Address",                 "ipv4"),
    258: ("Auth-Application-Id",             "uint32"),
    259: ("Acct-Application-Id",             "uint32"),
    260: ("Vendor-Specific-App-Id",          "grouped"),
    263: ("Session-Id",                      "str"),
    264: ("Origin-Host",                     "str"),
    265: ("Supported-Vendor-Id",             "uint32"),
    266: ("Vendor-Id",                       "uint32"),
    267: ("Firmware-Revision",               "uint32"),
    268: ("Result-Code",                     "uint32"),
    269: ("Product-Name",                    "str"),
    273: ("Disconnect-Cause",                "uint32"),
    274: ("Auth-Request-Type",               "uint32"),
    277: ("Auth-Session-State",              "uint32"),
    278: ("Origin-State-Id",                 "uint32"),
    279: ("Failed-AVP",                      "grouped"),
    281: ("Error-Message",                   "str"),
    282: ("Route-Record",                    "str"),
    283: ("Destination-Realm",               "str"),
    285: ("Re-Auth-Request-Type",            "uint32"),
    291: ("Authorization-Lifetime",          "uint32"),
    293: ("Destination-Host",                "str"),
    294: ("Error-Reporting-Host",            "str"),
    295: ("Termination-Cause",               "uint32"),
    296: ("Origin-Realm",                    "str"),
    297: ("Experimental-Result",             "grouped"),
    298: ("Experimental-Result-Code",        "uint32"),
    415: ("CC-Request-Number",               "uint32"),
    416: ("CC-Request-Type",                 "uint32"),
    417: ("CC-Service-Specific-Units",       "uint64"),
    420: ("CC-Time",                         "uint32"),
    421: ("CC-Total-Octets",                 "uint64"),
    423: ("Cost-Information",                "grouped"),
    424: ("Cost-Unit",                       "str"),
    425: ("Currency-Code",                   "uint32"),
    429: ("Exponent",                        "int32"),
    430: ("Final-Unit-Action",               "uint32"),
    431: ("Granted-Service-Unit",            "grouped"),
    432: ("Rating-Group",                    "uint32"),
    433: ("Redirect-Address-Type",           "uint32"),
    434: ("Redirect-Server",                 "grouped"),
    435: ("Redirect-Server-Address",         "str"),
    436: ("Requested-Action",                "uint32"),
    437: ("Requested-Service-Unit",          "grouped"),
    438: ("Restriction-Filter-Rule",         "hex"),
    439: ("Service-Identifier",              "uint32"),
    440: ("Service-Parameter-Info",          "grouped"),
    441: ("Service-Parameter-Type",          "uint32"),
    442: ("Service-Parameter-Value",         "hex"),
    443: ("Subscription-Id",                 "grouped"),
    444: ("Subscription-Id-Data",            "str"),
    445: ("Unit-Value",                      "grouped"),
    446: ("Used-Service-Unit",               "grouped"),
    447: ("Value-Digits",                    "int64"),
    448: ("Validity-Time",                   "uint32"),
    449: ("Final-Unit-Indication",           "grouped"),
    450: ("Subscription-Id-Type",            "uint32"),
    451: ("Tariff-Change-Usage",             "uint32"),
    452: ("Tariff-Time-Change",              "time"),
    453: ("CC-Input-Octets",                 "uint64"),
    454: ("CC-Output-Octets",                "uint64"),
    455: ("Multiple-Services-Indicator",     "uint32"),
    456: ("Multiple-Services-Credit-Control","grouped"),
    458: ("Trigger",                         "grouped"),
    459: ("Trigger-Type",                    "uint32"),
    461: ("Service-Context-Id",              "str"),
}

# 3GPP vendor-specific (vendor_id=10415)
_3GPP_META = {
    1:   ("IMSI",                  "str"),
    21:  ("3GPP-Charging-Id",      "hex"),
    23:  ("3GPP-MS-TimeZone",      "hex"),
    601: ("Public-Identity",       "str"),
    628: ("Supported-Features",    "grouped"),
    629: ("Feature-List-ID",       "uint32"),
    630: ("Feature-List",          "uint32"),
    700: ("User-Identity",         "grouped"),
    701: ("MSISDN",                "str"),
    702: ("User-Data",             "str"),
    703: ("Data-Reference",        "uint32"),
}

# Enum label maps
_ENUM = {
    268: RC_NAMES,
    295: {1:"LOGOUT",2:"ADMIN_RESET",3:"ADMIN_REBOOT",4:"SESSION_TIMEOUT",
          5:"USER_REQUEST",6:"AUTH_EXPIRED",7:"INSUFFICIENT_BALANCE"},
    416: {1:"INITIAL_REQUEST",2:"UPDATE_REQUEST",
          3:"TERMINATION_REQUEST",4:"EVENT_REQUEST"},
    450: {0:"END_USER_E164",1:"END_USER_IMSI",2:"END_USER_SIP_URI",
          3:"END_USER_NAI",4:"END_USER_PRIVATE"},
    455: {0:"MULTIPLE_SERVICES_NOT_SUPPORTED",1:"MULTIPLE_SERVICES_SUPPORTED"},
    258: {0:"Common",4:"Credit-Control",16777217:"3GPP-Sh",
          16777236:"3GPP-Gx",16777238:"3GPP-Gy"},
    259: {0:"Common",3:"Diameter-NAS"},
    266: {193:"Ericsson",10415:"3GPP",0:"IETF"},
    273: {0:"REBOOTING",1:"BUSY",2:"DO_NOT_WANT_TO_TALK_TO_YOU"},
    703: {11:"IMSUserState",12:"S-CSCFName",13:"InitialFilterCriteria",
          17:"PSIActivation",22:"STNSRAddress"},
}


def _fmt_time(raw: bytes) -> str:
    if len(raw) != 4:
        return raw.hex()
    ntp = struct.unpack("!I", raw)[0]
    DELTA = 2208988800
    try:
        unix = ntp - DELTA
        if unix < 0:
            unix = ntp   # already unix seconds (non-standard senders)
        return datetime.fromtimestamp(unix, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return raw.hex()


def _decode_value(code: int, vendor_id: int, raw: bytes, typ: str) -> str:
    try:
        if typ == "str":
            return raw.decode("utf-8", errors="replace")
        if typ == "uint32":
            val = struct.unpack("!I", raw)[0]
            lbl = _ENUM.get(code, {}).get(val)
            return f"{val} ({lbl})" if lbl else str(val)
        if typ == "uint64":
            return str(struct.unpack("!Q", raw)[0])
        if typ == "int32":
            return str(struct.unpack("!i", raw)[0])
        if typ == "int64":
            return str(struct.unpack("!q", raw)[0])
        if typ == "ipv4":
            return ".".join(str(b) for b in raw[2:6]) if len(raw) >= 6 else raw.hex()
        if typ == "time":
            return _fmt_time(raw)
        if typ == "grouped":
            return f"(grouped, {len(raw)} bytes)"
        return raw.hex()
    except Exception:
        return raw.hex()


def _avps_flat(avp_list: list, indent: int = 0) -> None:
    """Recursively dump all AVPs at DEBUG level – one line per AVP."""
    pad = "  " * (indent + 1)
    for code, flags, vendor_id, raw in avp_list:
        meta = _3GPP_META.get(code) if vendor_id == 10415 else _AVP_META.get(code)
        name, typ = meta if meta else (f"Unknown-{code}", "hex")
        vend = f"/vnd={vendor_id}" if vendor_id else ""
        fs   = ("V" if flags & 0x80 else "") + ("M" if flags & 0x40 else "") or "-"
        if typ == "grouped":
            log.debug("%s[%d%s f=%-2s] %s", pad, code, vend, fs, name)
            _avps_flat(decode_avps(raw), indent + 1)
        else:
            log.debug("%s[%d%s f=%-2s] %-34s= %s",
                      pad, code, vend, fs, name,
                      _decode_value(code, vendor_id, raw, typ))


# ============================================================================
# AVP encoder / decoder
# ============================================================================

def encode_avp(code: int, value: bytes,
               flags: int = 0x40, vendor_id: int = 0) -> bytes:
    if vendor_id:
        flags |= 0x80
        length = 12 + len(value)
        avp  = struct.pack("!I", code)
        avp += bytes([flags])
        avp += struct.pack("!I", length)[1:]
        avp += struct.pack("!I", vendor_id)
        avp += value
    else:
        length = 8 + len(value)
        avp  = struct.pack("!I", code)
        avp += bytes([flags])
        avp += struct.pack("!I", length)[1:]
        avp += value
    avp += b"\x00" * ((4 - len(value) % 4) % 4)
    return avp


def avp_str(code, text: str, **kw) -> bytes:
    return encode_avp(code, text.encode("utf-8"), **kw)

def avp_uint32(code, value: int, **kw) -> bytes:
    return encode_avp(code, struct.pack("!I", value), **kw)

def avp_uint64(code, value: int, **kw) -> bytes:
    return encode_avp(code, struct.pack("!Q", value), **kw)

def avp_ipv4(code, ip: str, **kw) -> bytes:
    parts = [int(x) for x in ip.split(".")]
    return encode_avp(code, struct.pack("!H4B", 1, *parts), **kw)

def avp_grouped(code, children: bytes, **kw) -> bytes:
    return encode_avp(code, children, **kw)


def decode_avps(data: bytes) -> list:
    avps, offset = [], 0
    while offset + 8 <= len(data):
        code   = struct.unpack("!I", data[offset:offset+4])[0]
        flags  = data[offset+4]
        length = struct.unpack("!I", b"\x00" + data[offset+5:offset+8])[0]
        if length < 8 or offset + length > len(data):
            break
        vendor_id = 0#!/usr/bin/env python3
"""
Diameter Server (RFC 6733 / 3GPP TS 32.299)
============================================
Supports:
  - CER / CEA  (Capabilities-Exchange)
  - DWR / DWA  (Device-Watchdog)
  - DPR / DPA  (Disconnect-Peer)
  - CCR / CCA  (Credit-Control: INITIAL, UPDATE, TERMINATION)

Features:
  - Rich AVP logging (all fields decoded, hex-dumped for unknowns)
  - Configurable CCR error injection (by MSISDN / session-pattern / req-type)
  - Thread-per-client TCP server
  - In-memory session store with balance tracking

Listen: xxxxxxx:3868  (TCP)
Pure Python - stdlib only, no third-party libraries required.

Usage:
  python3 diameter_server.py              # normal server mode
"""

import socket
import struct
import threading
import time
import logging
import traceback
import re
import sys
from datetime import datetime, timezone

# ============================================================================
# Logging setup  -  coloured, aligned
# ============================================================================

class _ColourFormatter(logging.Formatter):
    _COLOURS = {
        logging.DEBUG:    "\033[37m",
        logging.INFO:     "\033[36m",
        logging.WARNING:  "\033[33m",
        logging.ERROR:    "\033[31m",
        logging.CRITICAL: "\033[35m",
    }
    _RESET = "\033[0m"

    def format(self, record):
        colour = self._COLOURS.get(record.levelno, "")
        record.levelname = f"{colour}{record.levelname:<8}{self._RESET}"
        return super().format(record)

_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(_ColourFormatter(
    fmt="%(asctime)s %(levelname)s %(message)s",
    datefmt="%H:%M:%S"
))
logging.basicConfig(level=logging.INFO, handlers=[_handler])
log = logging.getLogger("diameter")


# ============================================================================
# Server identity
# ============================================================================

SERVER_HOST  = "192.168.66.29"
SERVER_PORT  = 3868
ORIGIN_HOST  = "test.com"
ORIGIN_REALM = "orig.test.com"
PRODUCT_NAME = "PythonDiamSrv"
VENDOR_ID    = 193   # Ericsson (as in trace)
AUTH_APP_ID  = 4     # Diameter Credit-Control


# ============================================================================
# Diameter constants
# ============================================================================

CMD_CER = 257
CMD_DWR = 280
CMD_DPR = 282
CMD_CCR = 272

FLAG_REQUEST   = 0x80
FLAG_PROXYABLE = 0x40
FLAG_ERROR     = 0x20

CC_REQ_NAMES = {1: "INITIAL", 2: "UPDATE", 3: "TERMINATION", 4: "EVENT"}

RC = {
    "SUCCESS":               2001,
    "MULTI_ROUND_AUTH":      1001,
    "CREDIT_LIMIT_REACHED":  4012,
    "USER_UNKNOWN":          5030,
    "UNABLE_TO_COMPLY":      5012,
    "INVALID_AVP_VALUE":     5004,
    "RATING_FAILED":         5031,
    "OUT_OF_SPACE":          4013,
    "AUTHORIZATION_REJECTED":5003,
}
RC_NAMES = {v: k for k, v in RC.items()}


# ============================================================================
# AVP metadata  - (name, decode_type)
# decode_type: str | uint32 | uint64 | int32 | int64 | ipv4 | grouped | time | hex
# ============================================================================

_AVP_META = {
    1:   ("User-Name",                       "str"),
    25:  ("Class",                           "hex"),
    27:  ("Session-Timeout",                 "uint32"),
    44:  ("Accounting-Session-Id",           "str"),
    55:  ("Event-Timestamp",                 "time"),
    85:  ("Acct-Interim-Interval",           "uint32"),
    257: ("Host-IP-Address",                 "ipv4"),
    258: ("Auth-Application-Id",             "uint32"),
    259: ("Acct-Application-Id",             "uint32"),
    260: ("Vendor-Specific-App-Id",          "grouped"),
    263: ("Session-Id",                      "str"),
    264: ("Origin-Host",                     "str"),
    265: ("Supported-Vendor-Id",             "uint32"),
    266: ("Vendor-Id",                       "uint32"),
    267: ("Firmware-Revision",               "uint32"),
    268: ("Result-Code",                     "uint32"),
    269: ("Product-Name",                    "str"),
    273: ("Disconnect-Cause",                "uint32"),
    274: ("Auth-Request-Type",               "uint32"),
    277: ("Auth-Session-State",              "uint32"),
    278: ("Origin-State-Id",                 "uint32"),
    279: ("Failed-AVP",                      "grouped"),
    281: ("Error-Message",                   "str"),
    282: ("Route-Record",                    "str"),
    283: ("Destination-Realm",               "str"),
    285: ("Re-Auth-Request-Type",            "uint32"),
    291: ("Authorization-Lifetime",          "uint32"),
    293: ("Destination-Host",                "str"),
    294: ("Error-Reporting-Host",            "str"),
    295: ("Termination-Cause",               "uint32"),
    296: ("Origin-Realm",                    "str"),
    297: ("Experimental-Result",             "grouped"),
    298: ("Experimental-Result-Code",        "uint32"),
    415: ("CC-Request-Number",               "uint32"),
    416: ("CC-Request-Type",                 "uint32"),
    417: ("CC-Service-Specific-Units",       "uint64"),
    420: ("CC-Time",                         "uint32"),
    421: ("CC-Total-Octets",                 "uint64"),
    423: ("Cost-Information",                "grouped"),
    424: ("Cost-Unit",                       "str"),
    425: ("Currency-Code",                   "uint32"),
    429: ("Exponent",                        "int32"),
    430: ("Final-Unit-Action",               "uint32"),
    431: ("Granted-Service-Unit",            "grouped"),
    432: ("Rating-Group",                    "uint32"),
    433: ("Redirect-Address-Type",           "uint32"),
    434: ("Redirect-Server",                 "grouped"),
    435: ("Redirect-Server-Address",         "str"),
    436: ("Requested-Action",                "uint32"),
    437: ("Requested-Service-Unit",          "grouped"),
    438: ("Restriction-Filter-Rule",         "hex"),
    439: ("Service-Identifier",              "uint32"),
    440: ("Service-Parameter-Info",          "grouped"),
    441: ("Service-Parameter-Type",          "uint32"),
    442: ("Service-Parameter-Value",         "hex"),
    443: ("Subscription-Id",                 "grouped"),
    444: ("Subscription-Id-Data",            "str"),
    445: ("Unit-Value",                      "grouped"),
    446: ("Used-Service-Unit",               "grouped"),
    447: ("Value-Digits",                    "int64"),
    448: ("Validity-Time",                   "uint32"),
    449: ("Final-Unit-Indication",           "grouped"),
    450: ("Subscription-Id-Type",            "uint32"),
    451: ("Tariff-Change-Usage",             "uint32"),
    452: ("Tariff-Time-Change",              "time"),
    453: ("CC-Input-Octets",                 "uint64"),
    454: ("CC-Output-Octets",                "uint64"),
    455: ("Multiple-Services-Indicator",     "uint32"),
    456: ("Multiple-Services-Credit-Control","grouped"),
    458: ("Trigger",                         "grouped"),
    459: ("Trigger-Type",                    "uint32"),
    461: ("Service-Context-Id",              "str"),
}

# 3GPP vendor-specific (vendor_id=10415)
_3GPP_META = {
    1:   ("IMSI",                  "str"),
    21:  ("3GPP-Charging-Id",      "hex"),
    23:  ("3GPP-MS-TimeZone",      "hex"),
    601: ("Public-Identity",       "str"),
    628: ("Supported-Features",    "grouped"),
    629: ("Feature-List-ID",       "uint32"),
    630: ("Feature-List",          "uint32"),
    700: ("User-Identity",         "grouped"),
    701: ("MSISDN",                "str"),
    702: ("User-Data",             "str"),
    703: ("Data-Reference",        "uint32"),
}

# Enum label maps
_ENUM = {
    268: RC_NAMES,
    295: {1:"LOGOUT",2:"ADMIN_RESET",3:"ADMIN_REBOOT",4:"SESSION_TIMEOUT",
          5:"USER_REQUEST",6:"AUTH_EXPIRED",7:"INSUFFICIENT_BALANCE"},
    416: {1:"INITIAL_REQUEST",2:"UPDATE_REQUEST",
          3:"TERMINATION_REQUEST",4:"EVENT_REQUEST"},
    450: {0:"END_USER_E164",1:"END_USER_IMSI",2:"END_USER_SIP_URI",
          3:"END_USER_NAI",4:"END_USER_PRIVATE"},
    455: {0:"MULTIPLE_SERVICES_NOT_SUPPORTED",1:"MULTIPLE_SERVICES_SUPPORTED"},
    258: {0:"Common",4:"Credit-Control",16777217:"3GPP-Sh",
          16777236:"3GPP-Gx",16777238:"3GPP-Gy"},
    259: {0:"Common",3:"Diameter-NAS"},
    266: {193:"Ericsson",10415:"3GPP",0:"IETF"},
    273: {0:"REBOOTING",1:"BUSY",2:"DO_NOT_WANT_TO_TALK_TO_YOU"},
    703: {11:"IMSUserState",12:"S-CSCFName",13:"InitialFilterCriteria",
          17:"PSIActivation",22:"STNSRAddress"},
}


def _fmt_time(raw: bytes) -> str:
    if len(raw) != 4:
        return raw.hex()
    ntp = struct.unpack("!I", raw)[0]
    DELTA = 2208988800
    try:
        unix = ntp - DELTA
        if unix < 0:
            unix = ntp   # already unix seconds (non-standard senders)
        return datetime.fromtimestamp(unix, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return raw.hex()


def _decode_value(code: int, vendor_id: int, raw: bytes, typ: str) -> str:
    try:
        if typ == "str":
            return raw.decode("utf-8", errors="replace")
        if typ == "uint32":
            val = struct.unpack("!I", raw)[0]
            lbl = _ENUM.get(code, {}).get(val)
            return f"{val} ({lbl})" if lbl else str(val)
        if typ == "uint64":
            return str(struct.unpack("!Q", raw)[0])
        if typ == "int32":
            return str(struct.unpack("!i", raw)[0])
        if typ == "int64":
            return str(struct.unpack("!q", raw)[0])
        if typ == "ipv4":
            return ".".join(str(b) for b in raw[2:6]) if len(raw) >= 6 else raw.hex()
        if typ == "time":
            return _fmt_time(raw)
        if typ == "grouped":
            return f"(grouped, {len(raw)} bytes)"
        return raw.hex()
    except Exception:
        return raw.hex()


def _avps_flat(avp_list: list, indent: int = 0) -> None:
    """Recursively dump all AVPs at DEBUG level – one line per AVP."""
    pad = "  " * (indent + 1)
    for code, flags, vendor_id, raw in avp_list:
        meta = _3GPP_META.get(code) if vendor_id == 10415 else _AVP_META.get(code)
        name, typ = meta if meta else (f"Unknown-{code}", "hex")
        vend = f"/vnd={vendor_id}" if vendor_id else ""
        fs   = ("V" if flags & 0x80 else "") + ("M" if flags & 0x40 else "") or "-"
        if typ == "grouped":
            log.debug("%s[%d%s f=%-2s] %s", pad, code, vend, fs, name)
            _avps_flat(decode_avps(raw), indent + 1)
        else:
            log.debug("%s[%d%s f=%-2s] %-34s= %s",
                      pad, code, vend, fs, name,
                      _decode_value(code, vendor_id, raw, typ))


# ============================================================================
# AVP encoder / decoder
# ============================================================================

def encode_avp(code: int, value: bytes,
               flags: int = 0x40, vendor_id: int = 0) -> bytes:
    if vendor_id:
        flags |= 0x80
        length = 12 + len(value)
        avp  = struct.pack("!I", code)
        avp += bytes([flags])
        avp += struct.pack("!I", length)[1:]
        avp += struct.pack("!I", vendor_id)
        avp += value
    else:
        length = 8 + len(value)
        avp  = struct.pack("!I", code)
        avp += bytes([flags])
        avp += struct.pack("!I", length)[1:]
        avp += value
    avp += b"\x00" * ((4 - len(value) % 4) % 4)
    return avp


def avp_str(code, text: str, **kw) -> bytes:
    return encode_avp(code, text.encode("utf-8"), **kw)

def avp_uint32(code, value: int, **kw) -> bytes:
    return encode_avp(code, struct.pack("!I", value), **kw)

def avp_uint64(code, value: int, **kw) -> bytes:
    return encode_avp(code, struct.pack("!Q", value), **kw)

def avp_ipv4(code, ip: str, **kw) -> bytes:
    parts = [int(x) for x in ip.split(".")]
    return encode_avp(code, struct.pack("!H4B", 1, *parts), **kw)

def avp_grouped(code, children: bytes, **kw) -> bytes:
    return encode_avp(code, children, **kw)


def decode_avps(data: bytes) -> list:
    avps, offset = [], 0
    while offset + 8 <= len(data):
        code   = struct.unpack("!I", data[offset:offset+4])[0]
        flags  = data[offset+4]
        length = struct.unpack("!I", b"\x00" + data[offset+5:offset+8])[0]
        if length < 8 or offset + length > len(data):
            break
        vendor_id = 0
        val_start = offset + 8
        if flags & 0x80:
            vendor_id = struct.unpack("!I", data[offset+8:offset+12])[0]
            val_start = offset + 12
        value = data[val_start: offset + length]
        avps.append((code, flags, vendor_id, value))
        offset += length + (4 - length % 4) % 4
    return avps


def find_avp(avps, code, vendor_id=0):
    for c, _, v, val in avps:
        if c == code and v == vendor_id:
            return val
    return None


# ============================================================================
# Message builder / parser
# ============================================================================

def build_message(cmd_code: int, app_id: int,
                  hop_id: int, end_id: int,
                  avp_bytes: bytes,
                  flags: int = 0x00) -> bytes:
    length = 20 + len(avp_bytes)
    hdr  = bytes([0x01])
    hdr += struct.pack("!I", length)[1:]
    hdr += bytes([flags])
    hdr += struct.pack("!I", cmd_code)[1:]
    hdr += struct.pack("!I", app_id)
    hdr += struct.pack("!I", hop_id)
    hdr += struct.pack("!I", end_id)
    return hdr + avp_bytes


def parse_header(data: bytes):
    if len(data) < 20:
        return None
    return (
        data[0],
        struct.unpack("!I", b"\x00" + data[1:4])[0],
        data[4],
        struct.unpack("!I", b"\x00" + data[5:8])[0],
        struct.unpack("!I", data[8:12])[0],
        struct.unpack("!I", data[12:16])[0],
        struct.unpack("!I", data[16:20])[0],
    )


# ============================================================================
#
#  CONFIGURABLE ERROR INJECTION
#  ─────────────────────────────
#  Add dicts to ERROR_RULES.  Rules are evaluated in order; first match wins.
#
#  Available match conditions (all optional, combined with AND):
#    "msisdn"       : exact MSISDN string
#    "msisdn_re"    : regex matched against MSISDN
#    "session_re"   : regex matched against Session-Id
#    "cc_req_type"  : int or list of ints  (1=INITIAL 2=UPDATE 3=TERM 4=EVENT)
#    "nth_request"  : fire only on every Nth matching request (int, default 1)
#
#  Response overrides (at least "result_code" is required):
#    "result_code"  : Diameter result code to return (e.g. 4012, 5030, 5012)
#    "grant_time"   : seconds to grant in CCA (default 0 when error)
#    "error_message": string for Error-Message AVP
#    "description"  : label shown in log
#
#  Common result codes:
#    2001 - SUCCESS
#    4012 - CREDIT_LIMIT_REACHED
#    4013 - OUT_OF_SPACE
#    5003 - AUTHORIZATION_REJECTED
#    5004 - INVALID_AVP_VALUE
#    5012 - UNABLE_TO_COMPLY
#    5030 - USER_UNKNOWN
#    5031 - RATING_FAILED
#
# ============================================================================

ERROR_RULES: list = [

    # ── Example 1: always reject Initial for a specific subscriber ──────────
    # {"msisdn":       "886905004412",
    #  "cc_req_type":  1,
    #  "result_code":  4012,
    #  "grant_time":   0,
    #  "error_message":"No credit at session start",
    #  "description":  "Block INITIAL for test MSISDN"},

    # ── Example 2: simulate rating failure every 3rd Update ─────────────────
    # {"msisdn_re":    "^8869",
    #  "cc_req_type":  2,
    #  "nth_request":  3,
    #  "result_code":  5031,
    #  "description":  "Periodic rating failure on UPDATE"},

    # ── Example 3: reject all Terminations with UNABLE_TO_COMPLY ────────────
    # {"cc_req_type":  3,
    #  "result_code":  5012,
    #  "error_message":"Termination rejected",
    #  "description":  "Reject all TERMINATION requests"},

    # ── Example 4: return USER_UNKNOWN for unknown prefix ───────────────────
    # {"msisdn_re":    "^0000",
    #  "result_code":  5030,
    #  "error_message":"Unknown subscriber",
    #  "description":  "Unknown-prefix MSISDN"},

]

_rule_counters: dict = {}
_rule_lock = threading.Lock()


def _apply_error_rules(msisdn: str, session_id: str, cc_req_type: int):
    for idx, rule in enumerate(ERROR_RULES):
        # ── Match conditions ────────────────────────────────────────────
        if "msisdn" in rule and rule["msisdn"] != msisdn:
            continue
        if "msisdn_re" in rule and not re.search(rule["msisdn_re"], msisdn):
            continue
        if "session_re" in rule and not re.search(rule["session_re"], session_id):
            continue
        if "cc_req_type" in rule:
            allowed = rule["cc_req_type"]
            if isinstance(allowed, int):
                allowed = [allowed]
            if cc_req_type not in allowed:
                continue
        # ── nth_request gate ────────────────────────────────────────────
        nth = rule.get("nth_request", 1)
        with _rule_lock:
            cnt = _rule_counters.get(idx, 0) + 1
            _rule_counters[idx] = cnt
        if cnt % nth != 0:
            continue
        # ── Rule fires ──────────────────────────────────────────────────
        return {
            "result_code":   rule["result_code"],
            "grant_time":    rule.get("grant_time", 0),
            "error_message": rule.get("error_message",
                                      RC_NAMES.get(rule["result_code"], "Error")),
            "description":   rule.get("description", f"rule[{idx}]"),
        }
    return None


# ============================================================================
# Message builders
# ============================================================================

def build_cea(hop_id, end_id, result_code=RC["SUCCESS"]) -> bytes:
    avps  = avp_str(264, ORIGIN_HOST)
    avps += avp_str(296, ORIGIN_REALM)
    avps += avp_ipv4(257, SERVER_HOST)
    avps += avp_str(269, PRODUCT_NAME, flags=0x00)
    avps += avp_uint32(266, VENDOR_ID)
    avps += avp_uint32(258, AUTH_APP_ID)
    avps += avp_uint32(268, result_code)
    avps += avp_str(281, RC_NAMES.get(result_code, "OK"), flags=0x00)
    return build_message(CMD_CER, 0, hop_id, end_id, avps, flags=0x00)


def build_dwa(hop_id, end_id) -> bytes:
    avps  = avp_uint32(268, RC["SUCCESS"])
    avps += avp_str(264, ORIGIN_HOST)
    avps += avp_str(296, ORIGIN_REALM)
    return build_message(CMD_DWR, 0, hop_id, end_id, avps, flags=0x00)


def build_dpa(hop_id, end_id) -> bytes:
    avps  = avp_uint32(268, RC["SUCCESS"])
    avps += avp_str(264, ORIGIN_HOST)
    avps += avp_str(296, ORIGIN_REALM)
    return build_message(CMD_DPR, 0, hop_id, end_id, avps, flags=0x00)


def build_cca(hop_id, end_id,
              session_id: bytes,
              cc_req_type: int, cc_req_num: int,
              event_ts: bytes,
              result_code:   int = RC["SUCCESS"],
              grant_time:    int = 100,
              error_message: str = "Undef") -> bytes:

    gsu   = avp_grouped(431, avp_uint32(420, grant_time))   # CC-Time inside GSU

    mscc_inner  = gsu
    mscc_inner += avp_uint32(439, 1)                         # Service-Identifier
    mscc_inner += avp_uint32(432, 1)                         # Rating-Group
    mscc_inner += avp_uint32(448, max(grant_time, 1))        # Validity-Time
    mscc = avp_grouped(456, mscc_inner)

    avps  = encode_avp(263, session_id)
    avps += avp_str(296, ORIGIN_REALM)
    avps += avp_str(264, ORIGIN_HOST)
    avps += avp_uint32(258, AUTH_APP_ID)
    avps += avp_uint32(278, int(time.time()) & 0xFFFFFFFF)
    avps += avp_uint32(416, cc_req_type)
    avps += avp_uint32(415, cc_req_num)
    if event_ts:
        avps += encode_avp(55, event_ts)
    avps += avp_uint32(268, result_code)
    avps += avp_str(281, error_message, flags=0x40)
    avps += mscc

    return build_message(CMD_CCR, AUTH_APP_ID,
                         hop_id, end_id, avps, flags=0x00)


# ============================================================================
# Session store
# ============================================================================

class SessionStore:
    DEFAULT_BALANCE = 600

    def __init__(self):
        self._lock     = threading.Lock()
        self._sessions: dict = {}

    def initial(self, sid: str, msisdn: str):
        with self._lock:
            self._sessions[sid] = {
                "msisdn":  msisdn,
                "balance": self.DEFAULT_BALANCE,
                "state":   "ACTIVE",
                "created": time.time(),
            }
        log.info("    SESSION INIT      msisdn=%-14s balance=%d", msisdn, self.DEFAULT_BALANCE)

    def update(self, sid: str, used: int) -> int:
        with self._lock:
            s = self._sessions.get(sid)
            if not s:
                log.warning("  SESSION UPDATE  unknown sid=%s", sid)
                return 0
            s["balance"] = max(0, s["balance"] - used)
            log.info("    SESSION UPDATE    msisdn=%-14s used=%-6d remaining=%d",
                     s["msisdn"], used, s["balance"])
            return s["balance"]

    def terminate(self, sid: str, used: int):
        with self._lock:
            s = self._sessions.pop(sid, None)
            if s:
                final = max(0, s["balance"] - used)
                log.info("    SESSION TERMINATE msisdn=%-14s used=%-6d final_balance=%d",
                         s["msisdn"], used, final)
            else:
                log.warning("    SESSION TERMINATE unknown sid=%s", sid)

    def get(self, sid: str):
        with self._lock:
            return dict(self._sessions.get(sid, {}))


sessions = SessionStore()


# ============================================================================
# Request handlers
# ============================================================================

def handle_cer(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)

    orig_host  = (find_avp(avps, 264) or b"").decode(errors="replace")
    orig_realm = (find_avp(avps, 296) or b"").decode(errors="replace")
    prod_name  = (find_avp(avps, 269) or b"").decode(errors="replace")
    host_ip_b  = find_avp(avps, 257)
    host_ip    = (".".join(str(b) for b in host_ip_b[2:6])
                  if host_ip_b and len(host_ip_b) >= 6 else "?")
    vendor_b   = find_avp(avps, 266)
    vendor     = struct.unpack("!I", vendor_b)[0] if vendor_b else 0
    app_b      = find_avp(avps, 258)
    app_val    = struct.unpack("!I", app_b)[0] if app_b else 0
    app_name   = {0:"Common",4:"Credit-Control",16777217:"3GPP-Sh"}.get(app_val, str(app_val))

    resp = build_cea(hop_id, end_id)
    log.info(">>> CER  host=%-28s realm=%-20s ip=%-15s vendor=%d app=%s product=%s",
             orig_host, orig_realm, host_ip, vendor, app_name, prod_name)
    log.info("<<< CEA  Result-Code=2001 (SUCCESS)")
    _avps_flat(decode_avps(body))
    return resp


def handle_dwr(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)
    orig_host = (find_avp(avps, 264) or b"").decode(errors="replace")
    state_b   = find_avp(avps, 278)
    state     = struct.unpack("!I", state_b)[0] if state_b else 0
    resp = build_dwa(hop_id, end_id)
    log.info(">>> DWR  host=%-28s state-id=%d  hop=0x%08x", orig_host, state, hop_id)
    log.info("<<< DWA  Result-Code=2001 (SUCCESS)")
    _avps_flat(decode_avps(body))
    return resp


def handle_dpr(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)
    cause_b = find_avp(avps, 273)
    cause   = struct.unpack("!I", cause_b)[0] if cause_b else 0
    cause_n = {0:"REBOOTING",1:"BUSY",2:"DO_NOT_WANT_TO_TALK_TO_YOU"}.get(cause, str(cause))
    resp = build_dpa(hop_id, end_id)
    log.info(">>> DPR  Disconnect-Cause=%s(%d)  hop=0x%08x", cause_n, cause, hop_id)
    log.info("<<< DPA  Result-Code=2001 (SUCCESS)")
    _avps_flat(decode_avps(body))
    return resp


def handle_ccr(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)

    # ── Extract all relevant AVPs ─────────────────────────────────────────
    session_id_b  = find_avp(avps, 263) or b""
    cc_type_b     = find_avp(avps, 416)
    cc_num_b      = find_avp(avps, 415)
    event_ts_b    = find_avp(avps, 55)
    dest_realm_b  = find_avp(avps, 283)
    dest_host_b   = find_avp(avps, 293)
    svc_ctx_b     = find_avp(avps, 461)
    orig_state_b  = find_avp(avps, 278)
    msi_b         = find_avp(avps, 455)
    orig_host_b   = find_avp(avps, 264)
    orig_realm_b  = find_avp(avps, 296)

    session_id  = session_id_b.decode(errors="replace")
    cc_req_type = struct.unpack("!I", cc_type_b)[0]   if cc_type_b   else 0
    cc_req_num  = struct.unpack("!I", cc_num_b)[0]    if cc_num_b    else 0
    dest_realm  = dest_realm_b.decode(errors="replace") if dest_realm_b else ""
    dest_host   = dest_host_b.decode(errors="replace")  if dest_host_b  else ""
    svc_ctx     = svc_ctx_b.decode(errors="replace")    if svc_ctx_b    else ""
    orig_state  = struct.unpack("!I", orig_state_b)[0]  if orig_state_b else 0
    msi         = struct.unpack("!I", msi_b)[0]         if msi_b        else 0
    orig_host   = orig_host_b.decode(errors="replace")  if orig_host_b  else ""
    orig_realm  = orig_realm_b.decode(errors="replace") if orig_realm_b else ""

    # ── Subscription-Id ───────────────────────────────────────────────────
    msisdn, sub_type = "unknown", 0
    sub_id_b = find_avp(avps, 443)
    if sub_id_b:
        sub_avps   = decode_avps(sub_id_b)
        sub_type_b = find_avp(sub_avps, 450)
        sub_data_b = find_avp(sub_avps, 444)
        if sub_type_b: sub_type = struct.unpack("!I", sub_type_b)[0]
        if sub_data_b: msisdn   = sub_data_b.decode(errors="replace")

    # ── Used-Service-Unit ────────────────────────────────────────────────
    used_units, used_time, used_in, used_out = 0, 0, 0, 0
    used_b = find_avp(avps, 446)
    if used_b:
        u = decode_avps(used_b)
        cc_ssu = find_avp(u, 417)
        cc_t   = find_avp(u, 420)
        cc_i   = find_avp(u, 453)
        cc_o   = find_avp(u, 454)
        if cc_ssu: used_units = struct.unpack("!Q", cc_ssu)[0]
        if cc_t:   used_time  = struct.unpack("!I", cc_t)[0]
        if cc_i:   used_in    = struct.unpack("!Q", cc_i)[0]
        if cc_o:   used_out   = struct.unpack("!Q", cc_o)[0]

    # ── Requested-Service-Unit ───────────────────────────────────────────
    req_units = 0
    rsu_b = find_avp(avps, 437)
    if rsu_b:
        r = decode_avps(rsu_b)
        rsu_ssu = find_avp(r, 417)
        if rsu_ssu: req_units = struct.unpack("!Q", rsu_ssu)[0]

    # ── Termination-Cause ────────────────────────────────────────────────
    term_cause_str = ""
    if cc_req_type == 3:
        tc_b = find_avp(avps, 295)
        if tc_b:
            tc = struct.unpack("!I", tc_b)[0]
            term_cause_str = (
                f"  Termination-Cause = {tc} "
                f"({_ENUM[295].get(tc, 'UNKNOWN')})")

    # ── Event-Timestamp ──────────────────────────────────────────────────
    ts_str = _fmt_time(event_ts_b) if event_ts_b else "N/A"

    # ── 3GPP-MS-TimeZone (vendor 10415, code 23) ─────────────────────────
    tz_b = find_avp(avps, 23, vendor_id=10415)
    tz_str = tz_b.hex() if tz_b else "N/A"

    type_name  = CC_REQ_NAMES.get(cc_req_type, f"TYPE-{cc_req_type}")
    sub_t_name = {0:"E164",1:"IMSI",2:"SIP-URI",3:"NAI",4:"PRIVATE"}.get(sub_type, str(sub_type))
    msi_name   = {0:"NOT_SUPPORTED",1:"SUPPORTED"}.get(msi, str(msi))

    # ── CCR: single structured log line  <KEY>=<VALUE>,... ──────────────
    def _avp_str_val(raw):
        """Decode bytes: printable ASCII -> str, else hex."""
        if not raw:
            return ""
        try:
            s = raw.decode("ascii")
            if s.isprintable():
                return s.rstrip("\x00")
        except Exception:
            pass
        return raw.hex()

    # Collect Service-Parameter-Info (code 440) in wire order
    _svc_param_pairs = []
    for _c, _f, _v, _r in avps:
        if _c == 440:
            _sp = decode_avps(_r)
            _spt_b = find_avp(_sp, 441)
            _spv_b = find_avp(_sp, 442)
            _spt = struct.unpack("!I", _spt_b)[0] if _spt_b else 0
            _spv = _avp_str_val(_spv_b)
            _svc_param_pairs.append((_spt, _spv))

    # Decode Ericsson AVP 1074 (SCAP_Location_Info / calling MSISDN)
    _e1074_str = ""
    _e1074_b = find_avp(avps, 1074, vendor_id=193)
    if _e1074_b:
        _e1074_str = _avp_str_val(_e1074_b)

    # Decode Ericsson AVP 1082 (SCAP_Tariff_Class) – uint32 in 4 bytes
    _e1082_str = ""
    _e1082_b = find_avp(avps, 1082, vendor_id=193)
    if _e1082_b and len(_e1082_b) >= 4:
        _e1082_str = str(struct.unpack("!I", _e1082_b[:4])[0])

    # Decode Ericsson AVP 1075 (SCAP_Other_Party_Info) – grouped sub-AVPs:
    #   1076 = type, 1077 = nature, 1078 = data  (all Ericsson vnd=193)
    _e1075_type = _e1075_nature = _e1075_data = ""
    _e1075_b = find_avp(avps, 1075, vendor_id=193)
    if _e1075_b:
        _e1075_inner = decode_avps(_e1075_b)
        _t_b = find_avp(_e1075_inner, 1076, vendor_id=193)
        _n_b = find_avp(_e1075_inner, 1077, vendor_id=193)
        _d_b = find_avp(_e1075_inner, 1078, vendor_id=193)
        if _t_b and len(_t_b) >= 4:
            _e1075_type   = str(struct.unpack("!I", _t_b[:4])[0])
        if _n_b and len(_n_b) >= 4:
            _e1075_nature = str(struct.unpack("!I", _n_b[:4])[0])
        if _d_b:
            _e1075_data   = _avp_str_val(_d_b)

    # Build RSU / USU display
    if cc_req_type in (2, 3):
        _rsu_usu_key = "CC_SERVICE_SPECIFIC_UNITS_USED"
        _rsu_usu_val = str(used_units)
    else:
        _rsu_usu_key = "CC_SERVICE_SPECIFIC_UNITS"
        _rsu_usu_val = str(req_units)

    # Termination-Cause
    _tc_str = ""
    if cc_req_type == 3:
        _tc_b2 = find_avp(avps, 295)
        if _tc_b2:
            _tc2 = struct.unpack("!I", _tc_b2)[0]
            _tc_str = f",<TERMINATION_CAUSE>=<{_tc2}:{_ENUM[295].get(_tc2,'UNKNOWN')}>"

    # Application-Id label (app_id from header)
    _app_label = {0:"Common",4:"Credit-Control",16777217:"3GPP-Sh",
                  16777238:"3GPP-Gy",4294967295:"Relay"}.get(app_id, str(app_id))

    # Build parts list in the exact order from the example
    _parts = [
        f"command_code=<Credit_Control>",
        f"application_id=<{_app_label}>",
        f"hop_id=<{hop_id}>",
        f"end_id=<{end_id}>",
        f"<SESSION_ID>=<{session_id}>",
        f"<ORIGIN_REALM>=<{orig_realm}>",
        f"<ORIGIN_HOST>=<{orig_host}>",
        f"<DESTINATION_REALM>=<{dest_realm}>",
        f"<DESTINATION_HOST>=<{dest_host}>",
        f"<AUTH_APPLICATION_ID>=<{app_id}>",
        f"<SERVICE_CONTEXT_ID>=<{svc_ctx}>",
        f"<ORIGIN_STATE_ID>=<{orig_state}>",
        f"<CC_REQUEST_TYPE>=<{cc_req_type}:{type_name}_REQUEST>" if not type_name.endswith("_REQUEST") else f"<CC_REQUEST_TYPE>=<{cc_req_type}:{type_name}>",
        f"<{_rsu_usu_key}>=<{_rsu_usu_val}>",
        f"<CC_REQUEST_NUMBER>=<{cc_req_num}>",
        f"<EVENT_TIMESTAMP>=<{event_ts_b.hex() if event_ts_b else 'N/A'}>",
        f"<3GPP_MS_TIMEZONE>=<{tz_str}>",
        f"<MULTIPLE_SERVICES_INDICATOR>=<{msi}>",
        f"<SERVICE_IDENTIFIER>=<{struct.unpack('!I', find_avp(avps,439))[0] if find_avp(avps,439) else 0}>",
    ]
    if _e1074_str:
        _parts.append(f"<ERICSSON_SCAP_Location_Info>=<{_e1074_str}>")
    _parts += [
        f"<SUBSCRIPTION_ID_TYPE>=<{sub_type}>",
        f"<SUBSCRIPTION_ID_DATA>=<{msisdn}>",
    ]
    if _e1082_str:
        _parts.append(f"<ERICSSON_SCAP_Tariff_Class>=<{_e1082_str}>")
    if _e1075_type:
        _parts.append(f"<ERICSSON_SCAP_Other_Party_Id_Type>=<{_e1075_type}>")
    if _e1075_nature:
        _parts.append(f"<ERICSSON_SCAP_Other_Party_Id_Nature>=<{_e1075_nature}>")
    if _e1075_data:
        _parts.append(f"<ERICSSON_SCAP_Other_Party_Id_Data>=<{_e1075_data}>")
    for _spt, _spv in _svc_param_pairs:
        _parts.append(f"<SERVICE_PARAMETER_TYPE>=<{_spt}>")
        _parts.append(f"<SERVICE_PARAMETER_VALUE>=<{_spv}>")
    if _tc_str:
        # already formatted with leading comma
        _parts.append(_tc_str.lstrip(","))

    log.info(">>> CCR  %s", ",".join(_parts))

    # ========================================================================
    # Decision logic
    # ========================================================================
    result_code   = RC["SUCCESS"]
    grant_time    = 100
    error_message = "Undef"

    # 1. Error injection rules (highest priority)
    injected = _apply_error_rules(msisdn, session_id, cc_req_type)
    if injected:
        result_code   = injected["result_code"]
        grant_time    = injected["grant_time"]
        error_message = injected["error_message"]
        log.warning("  [INJECT] %s  rc=%d (%s)  grant=%d",
                    injected["description"], result_code,
                    RC_NAMES.get(result_code, "?"), grant_time)
    else:
        # 2. Normal session state machine
        if cc_req_type == 1:          # INITIAL
            sessions.initial(session_id, msisdn)

        elif cc_req_type == 2:        # UPDATE
            remaining = sessions.update(session_id, used_units)
            if remaining == 0:
                result_code   = RC["CREDIT_LIMIT_REACHED"]
                grant_time    = 0
                error_message = "Credit exhausted"

        elif cc_req_type == 3:        # TERMINATION
            sessions.terminate(session_id, used_units)

    # Build response
    resp = build_cca(hop_id, end_id,
                     session_id_b, cc_req_type, cc_req_num,
                     event_ts_b,
                     result_code   = result_code,
                     grant_time    = grant_time,
                     error_message = error_message)

    rc_name = RC_NAMES.get(result_code, str(result_code))
    log.info("<<< CCA  %-11s rc=%d (%s)  grant=%ds  msisdn=%-14s sid=%s",
             type_name, result_code, rc_name, grant_time, msisdn, session_id)
    return resp


DISPATCH = {
    CMD_CER: handle_cer,
    CMD_DWR: handle_dwr,
    CMD_DPR: handle_dpr,
    CMD_CCR: handle_ccr,
}


# ============================================================================
# TCP server
# ============================================================================

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by peer")
        buf += chunk
    return buf


def client_handler(conn: socket.socket, addr):
    peer = f"{addr[0]}:{addr[1]}"
    log.info("=" * 70)
    log.info("CONNECT  peer=%s", peer)
    try:
        while True:
            raw_hdr = recv_exact(conn, 20)
            hdr = parse_header(raw_hdr)
            if hdr is None:
                log.warning("Malformed 20-byte header from %s", peer)
                break

            version, length, flags, cmd, app_id, hop_id, end_id = hdr
            body_len = length - 20
            if body_len < 0:
                log.warning("Negative body length from %s", peer)
                break

            body = recv_exact(conn, body_len) if body_len > 0 else b""

            if not (flags & FLAG_REQUEST):
                log.debug("  Ignoring unsolicited Answer cmd=%d", cmd)
                continue

            handler = DISPATCH.get(cmd)
            if handler:
                try:
                    response = handler(hdr, body)
                    conn.sendall(response)
                except Exception as exc:
                    log.error("Handler error cmd=%d: %s", cmd, exc)
                    traceback.print_exc()
            else:
                log.warning("UNHANDLED cmd=%d flags=0x%02x from %s", cmd, flags, peer)

    except ConnectionError as exc:
        log.info("DISCONNECT  peer=%s  reason=%s", peer, exc)
    except Exception as exc:
        log.error("Unexpected error peer=%s: %s", peer, exc)
        traceback.print_exc()
    finally:
        conn.close()
        log.info("CLOSED  peer=%s", peer)


def run_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((SERVER_HOST, SERVER_PORT))
    srv.listen(32)
    log.info("=" * 70)
    log.info("Diameter Server  -  started")
    log.info("  Listen        : %s:%d (TCP)", SERVER_HOST, SERVER_PORT)
    log.info("  Origin-Host   : %s", ORIGIN_HOST)
    log.info("  Origin-Realm  : %s", ORIGIN_REALM)
    log.info("  Vendor-Id     : %d  (Ericsson)", VENDOR_ID)
    log.info("  Auth-App-Id   : %d  (Diameter Credit-Control)", AUTH_APP_ID)
    if ERROR_RULES:
        log.info("  Error rules   : %d active", len(ERROR_RULES))
        for i, r in enumerate(ERROR_RULES):
            log.info("    [%d] %-40s -> result=%d (%s)",
                     i, r.get("description", "(no description)"),
                     r["result_code"], RC_NAMES.get(r["result_code"], "?"))
    else:
        log.info("  Error rules   : none (edit ERROR_RULES to add)")
    log.info("=" * 70)
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=client_handler, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        log.info("Server shutting down.")
    finally:
        srv.close()



# ============================================================================
# Entry point
# ============================================================================

if __name__ == "__main__":
    run_server()
        val_start = offset + 8
        if flags & 0x80:
            vendor_id = struct.unpack("!I", data[offset+8:offset+12])[0]
            val_start = offset + 12
        value = data[val_start: offset + length]
        avps.append((code, flags, vendor_id, value))
        offset += length + (4 - length % 4) % 4
    return avps


def find_avp(avps, code, vendor_id=0):
    for c, _, v, val in avps:
        if c == code and v == vendor_id:
            return val
    return None


# ============================================================================
# Message builder / parser
# ============================================================================

def build_message(cmd_code: int, app_id: int,
                  hop_id: int, end_id: int,
                  avp_bytes: bytes,
                  flags: int = 0x00) -> bytes:
    length = 20 + len(avp_bytes)
    hdr  = bytes([0x01])
    hdr += struct.pack("!I", length)[1:]
    hdr += bytes([flags])
    hdr += struct.pack("!I", cmd_code)[1:]
    hdr += struct.pack("!I", app_id)
    hdr += struct.pack("!I", hop_id)
    hdr += struct.pack("!I", end_id)
    return hdr + avp_bytes


def parse_header(data: bytes):
    if len(data) < 20:
        return None
    return (
        data[0],
        struct.unpack("!I", b"\x00" + data[1:4])[0],
        data[4],
        struct.unpack("!I", b"\x00" + data[5:8])[0],
        struct.unpack("!I", data[8:12])[0],
        struct.unpack("!I", data[12:16])[0],
        struct.unpack("!I", data[16:20])[0],
    )


# ============================================================================
#
#  CONFIGURABLE ERROR INJECTION
#  ─────────────────────────────
#  Add dicts to ERROR_RULES.  Rules are evaluated in order; first match wins.
#
#  Available match conditions (all optional, combined with AND):
#    "msisdn"       : exact MSISDN string
#    "msisdn_re"    : regex matched against MSISDN
#    "session_re"   : regex matched against Session-Id
#    "cc_req_type"  : int or list of ints  (1=INITIAL 2=UPDATE 3=TERM 4=EVENT)
#    "nth_request"  : fire only on every Nth matching request (int, default 1)
#
#  Response overrides (at least "result_code" is required):
#    "result_code"  : Diameter result code to return (e.g. 4012, 5030, 5012)
#    "grant_time"   : seconds to grant in CCA (default 0 when error)
#    "error_message": string for Error-Message AVP
#    "description"  : label shown in log
#
#  Common result codes:
#    2001 - SUCCESS
#    4012 - CREDIT_LIMIT_REACHED
#    4013 - OUT_OF_SPACE
#    5003 - AUTHORIZATION_REJECTED
#    5004 - INVALID_AVP_VALUE
#    5012 - UNABLE_TO_COMPLY
#    5030 - USER_UNKNOWN
#    5031 - RATING_FAILED
#
# ============================================================================

ERROR_RULES: list = [

    # ── Example 1: always reject Initial for a specific subscriber ──────────
    # {"msisdn":       "886905004412",
    #  "cc_req_type":  1,
    #  "result_code":  4012,
    #  "grant_time":   0,
    #  "error_message":"No credit at session start",
    #  "description":  "Block INITIAL for test MSISDN"},

    # ── Example 2: simulate rating failure every 3rd Update ─────────────────
    # {"msisdn_re":    "^8869",
    #  "cc_req_type":  2,
    #  "nth_request":  3,
    #  "result_code":  5031,
    #  "description":  "Periodic rating failure on UPDATE"},

    # ── Example 3: reject all Terminations with UNABLE_TO_COMPLY ────────────
    # {"cc_req_type":  3,
    #  "result_code":  5012,
    #  "error_message":"Termination rejected",
    #  "description":  "Reject all TERMINATION requests"},

    # ── Example 4: return USER_UNKNOWN for unknown prefix ───────────────────
    # {"msisdn_re":    "^0000",
    #  "result_code":  5030,
    #  "error_message":"Unknown subscriber",
    #  "description":  "Unknown-prefix MSISDN"},

]

_rule_counters: dict = {}
_rule_lock = threading.Lock()


def _apply_error_rules(msisdn: str, session_id: str, cc_req_type: int):
    for idx, rule in enumerate(ERROR_RULES):
        # ── Match conditions ────────────────────────────────────────────
        if "msisdn" in rule and rule["msisdn"] != msisdn:
            continue
        if "msisdn_re" in rule and not re.search(rule["msisdn_re"], msisdn):
            continue
        if "session_re" in rule and not re.search(rule["session_re"], session_id):
            continue
        if "cc_req_type" in rule:
            allowed = rule["cc_req_type"]
            if isinstance(allowed, int):
                allowed = [allowed]
            if cc_req_type not in allowed:
                continue
        # ── nth_request gate ────────────────────────────────────────────
        nth = rule.get("nth_request", 1)
        with _rule_lock:
            cnt = _rule_counters.get(idx, 0) + 1
            _rule_counters[idx] = cnt
        if cnt % nth != 0:
            continue
        # ── Rule fires ──────────────────────────────────────────────────
        return {
            "result_code":   rule["result_code"],
            "grant_time":    rule.get("grant_time", 0),
            "error_message": rule.get("error_message",
                                      RC_NAMES.get(rule["result_code"], "Error")),
            "description":   rule.get("description", f"rule[{idx}]"),
        }
    return None


# ============================================================================
# Message builders
# ============================================================================

def build_cea(hop_id, end_id, result_code=RC["SUCCESS"]) -> bytes:
    avps  = avp_str(264, ORIGIN_HOST)
    avps += avp_str(296, ORIGIN_REALM)
    avps += avp_ipv4(257, SERVER_HOST)
    avps += avp_str(269, PRODUCT_NAME, flags=0x00)
    avps += avp_uint32(266, VENDOR_ID)
    avps += avp_uint32(258, AUTH_APP_ID)
    avps += avp_uint32(268, result_code)
    avps += avp_str(281, RC_NAMES.get(result_code, "OK"), flags=0x00)
    return build_message(CMD_CER, 0, hop_id, end_id, avps, flags=0x00)


def build_dwa(hop_id, end_id) -> bytes:
    avps  = avp_uint32(268, RC["SUCCESS"])
    avps += avp_str(264, ORIGIN_HOST)
    avps += avp_str(296, ORIGIN_REALM)
    return build_message(CMD_DWR, 0, hop_id, end_id, avps, flags=0x00)


def build_dpa(hop_id, end_id) -> bytes:
    avps  = avp_uint32(268, RC["SUCCESS"])
    avps += avp_str(264, ORIGIN_HOST)
    avps += avp_str(296, ORIGIN_REALM)
    return build_message(CMD_DPR, 0, hop_id, end_id, avps, flags=0x00)


def build_cca(hop_id, end_id,
              session_id: bytes,
              cc_req_type: int, cc_req_num: int,
              event_ts: bytes,
              result_code:   int = RC["SUCCESS"],
              grant_time:    int = 100,
              error_message: str = "Undef") -> bytes:

    gsu   = avp_grouped(431, avp_uint32(420, grant_time))   # CC-Time inside GSU

    mscc_inner  = gsu
    mscc_inner += avp_uint32(439, 1)                         # Service-Identifier
    mscc_inner += avp_uint32(432, 1)                         # Rating-Group
    mscc_inner += avp_uint32(448, max(grant_time, 1))        # Validity-Time
    mscc = avp_grouped(456, mscc_inner)

    avps  = encode_avp(263, session_id)
    avps += avp_str(296, ORIGIN_REALM)
    avps += avp_str(264, ORIGIN_HOST)
    avps += avp_uint32(258, AUTH_APP_ID)
    avps += avp_uint32(278, int(time.time()) & 0xFFFFFFFF)
    avps += avp_uint32(416, cc_req_type)
    avps += avp_uint32(415, cc_req_num)
    if event_ts:
        avps += encode_avp(55, event_ts)
    avps += avp_uint32(268, result_code)
    avps += avp_str(281, error_message, flags=0x40)
    avps += mscc

    return build_message(CMD_CCR, AUTH_APP_ID,
                         hop_id, end_id, avps, flags=0x00)


# ============================================================================
# Session store
# ============================================================================

class SessionStore:
    DEFAULT_BALANCE = 600

    def __init__(self):
        self._lock     = threading.Lock()
        self._sessions: dict = {}

    def initial(self, sid: str, msisdn: str):
        with self._lock:
            self._sessions[sid] = {
                "msisdn":  msisdn,
                "balance": self.DEFAULT_BALANCE,
                "state":   "ACTIVE",
                "created": time.time(),
            }
        log.info("    SESSION INIT      msisdn=%-14s balance=%d", msisdn, self.DEFAULT_BALANCE)

    def update(self, sid: str, used: int) -> int:
        with self._lock:
            s = self._sessions.get(sid)
            if not s:
                log.warning("  SESSION UPDATE  unknown sid=%s", sid)
                return 0
            s["balance"] = max(0, s["balance"] - used)
            log.info("    SESSION UPDATE    msisdn=%-14s used=%-6d remaining=%d",
                     s["msisdn"], used, s["balance"])
            return s["balance"]

    def terminate(self, sid: str, used: int):
        with self._lock:
            s = self._sessions.pop(sid, None)
            if s:
                final = max(0, s["balance"] - used)
                log.info("    SESSION TERMINATE msisdn=%-14s used=%-6d final_balance=%d",
                         s["msisdn"], used, final)
            else:
                log.warning("    SESSION TERMINATE unknown sid=%s", sid)

    def get(self, sid: str):
        with self._lock:
            return dict(self._sessions.get(sid, {}))


sessions = SessionStore()


# ============================================================================
# Request handlers
# ============================================================================

def handle_cer(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)

    orig_host  = (find_avp(avps, 264) or b"").decode(errors="replace")
    orig_realm = (find_avp(avps, 296) or b"").decode(errors="replace")
    prod_name  = (find_avp(avps, 269) or b"").decode(errors="replace")
    host_ip_b  = find_avp(avps, 257)
    host_ip    = (".".join(str(b) for b in host_ip_b[2:6])
                  if host_ip_b and len(host_ip_b) >= 6 else "?")
    vendor_b   = find_avp(avps, 266)
    vendor     = struct.unpack("!I", vendor_b)[0] if vendor_b else 0
    app_b      = find_avp(avps, 258)
    app_val    = struct.unpack("!I", app_b)[0] if app_b else 0
    app_name   = {0:"Common",4:"Credit-Control",16777217:"3GPP-Sh"}.get(app_val, str(app_val))

    resp = build_cea(hop_id, end_id)
    log.info(">>> CER  host=%-28s realm=%-20s ip=%-15s vendor=%d app=%s product=%s",
             orig_host, orig_realm, host_ip, vendor, app_name, prod_name)
    log.info("<<< CEA  Result-Code=2001 (SUCCESS)")
    _avps_flat(decode_avps(body))
    return resp


def handle_dwr(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)
    orig_host = (find_avp(avps, 264) or b"").decode(errors="replace")
    state_b   = find_avp(avps, 278)
    state     = struct.unpack("!I", state_b)[0] if state_b else 0
    resp = build_dwa(hop_id, end_id)
    log.info(">>> DWR  host=%-28s state-id=%d  hop=0x%08x", orig_host, state, hop_id)
    log.info("<<< DWA  Result-Code=2001 (SUCCESS)")
    _avps_flat(decode_avps(body))
    return resp


def handle_dpr(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)
    cause_b = find_avp(avps, 273)
    cause   = struct.unpack("!I", cause_b)[0] if cause_b else 0
    cause_n = {0:"REBOOTING",1:"BUSY",2:"DO_NOT_WANT_TO_TALK_TO_YOU"}.get(cause, str(cause))
    resp = build_dpa(hop_id, end_id)
    log.info(">>> DPR  Disconnect-Cause=%s(%d)  hop=0x%08x", cause_n, cause, hop_id)
    log.info("<<< DPA  Result-Code=2001 (SUCCESS)")
    _avps_flat(decode_avps(body))
    return resp


def handle_ccr(hdr, body: bytes) -> bytes:
    _, length, flags, cmd, app_id, hop_id, end_id = hdr
    avps = decode_avps(body)

    # ── Extract all relevant AVPs ─────────────────────────────────────────
    session_id_b  = find_avp(avps, 263) or b""
    cc_type_b     = find_avp(avps, 416)
    cc_num_b      = find_avp(avps, 415)
    event_ts_b    = find_avp(avps, 55)
    dest_realm_b  = find_avp(avps, 283)
    dest_host_b   = find_avp(avps, 293)
    svc_ctx_b     = find_avp(avps, 461)
    orig_state_b  = find_avp(avps, 278)
    msi_b         = find_avp(avps, 455)
    orig_host_b   = find_avp(avps, 264)
    orig_realm_b  = find_avp(avps, 296)

    session_id  = session_id_b.decode(errors="replace")
    cc_req_type = struct.unpack("!I", cc_type_b)[0]   if cc_type_b   else 0
    cc_req_num  = struct.unpack("!I", cc_num_b)[0]    if cc_num_b    else 0
    dest_realm  = dest_realm_b.decode(errors="replace") if dest_realm_b else ""
    dest_host   = dest_host_b.decode(errors="replace")  if dest_host_b  else ""
    svc_ctx     = svc_ctx_b.decode(errors="replace")    if svc_ctx_b    else ""
    orig_state  = struct.unpack("!I", orig_state_b)[0]  if orig_state_b else 0
    msi         = struct.unpack("!I", msi_b)[0]         if msi_b        else 0
    orig_host   = orig_host_b.decode(errors="replace")  if orig_host_b  else ""
    orig_realm  = orig_realm_b.decode(errors="replace") if orig_realm_b else ""

    # ── Subscription-Id ───────────────────────────────────────────────────
    msisdn, sub_type = "unknown", 0
    sub_id_b = find_avp(avps, 443)
    if sub_id_b:
        sub_avps   = decode_avps(sub_id_b)
        sub_type_b = find_avp(sub_avps, 450)
        sub_data_b = find_avp(sub_avps, 444)
        if sub_type_b: sub_type = struct.unpack("!I", sub_type_b)[0]
        if sub_data_b: msisdn   = sub_data_b.decode(errors="replace")

    # ── Used-Service-Unit ────────────────────────────────────────────────
    used_units, used_time, used_in, used_out = 0, 0, 0, 0
    used_b = find_avp(avps, 446)
    if used_b:
        u = decode_avps(used_b)
        cc_ssu = find_avp(u, 417)
        cc_t   = find_avp(u, 420)
        cc_i   = find_avp(u, 453)
        cc_o   = find_avp(u, 454)
        if cc_ssu: used_units = struct.unpack("!Q", cc_ssu)[0]
        if cc_t:   used_time  = struct.unpack("!I", cc_t)[0]
        if cc_i:   used_in    = struct.unpack("!Q", cc_i)[0]
        if cc_o:   used_out   = struct.unpack("!Q", cc_o)[0]

    # ── Requested-Service-Unit ───────────────────────────────────────────
    req_units = 0
    rsu_b = find_avp(avps, 437)
    if rsu_b:
        r = decode_avps(rsu_b)
        rsu_ssu = find_avp(r, 417)
        if rsu_ssu: req_units = struct.unpack("!Q", rsu_ssu)[0]

    # ── Termination-Cause ────────────────────────────────────────────────
    term_cause_str = ""
    if cc_req_type == 3:
        tc_b = find_avp(avps, 295)
        if tc_b:
            tc = struct.unpack("!I", tc_b)[0]
            term_cause_str = (
                f"  Termination-Cause = {tc} "
                f"({_ENUM[295].get(tc, 'UNKNOWN')})")

    # ── Event-Timestamp ──────────────────────────────────────────────────
    ts_str = _fmt_time(event_ts_b) if event_ts_b else "N/A"

    # ── 3GPP-MS-TimeZone (vendor 10415, code 23) ─────────────────────────
    tz_b = find_avp(avps, 23, vendor_id=10415)
    tz_str = tz_b.hex() if tz_b else "N/A"

    type_name  = CC_REQ_NAMES.get(cc_req_type, f"TYPE-{cc_req_type}")
    sub_t_name = {0:"E164",1:"IMSI",2:"SIP-URI",3:"NAI",4:"PRIVATE"}.get(sub_type, str(sub_type))
    msi_name   = {0:"NOT_SUPPORTED",1:"SUPPORTED"}.get(msi, str(msi))

    # ── CCR: single structured log line  <KEY>=<VALUE>,... ──────────────
    def _avp_str_val(raw):
        """Decode bytes: printable ASCII -> str, else hex."""
        if not raw:
            return ""
        try:
            s = raw.decode("ascii")
            if s.isprintable():
                return s.rstrip("\x00")
        except Exception:
            pass
        return raw.hex()

    # Collect Service-Parameter-Info (code 440) in wire order
    _svc_param_pairs = []
    for _c, _f, _v, _r in avps:
        if _c == 440:
            _sp = decode_avps(_r)
            _spt_b = find_avp(_sp, 441)
            _spv_b = find_avp(_sp, 442)
            _spt = struct.unpack("!I", _spt_b)[0] if _spt_b else 0
            _spv = _avp_str_val(_spv_b)
            _svc_param_pairs.append((_spt, _spv))

    # Decode Ericsson AVP 1074 (SCAP_Location_Info / calling MSISDN)
    _e1074_str = ""
    _e1074_b = find_avp(avps, 1074, vendor_id=193)
    if _e1074_b:
        _e1074_str = _avp_str_val(_e1074_b)

    # Decode Ericsson AVP 1082 (SCAP_Tariff_Class) – uint32 in 4 bytes
    _e1082_str = ""
    _e1082_b = find_avp(avps, 1082, vendor_id=193)
    if _e1082_b and len(_e1082_b) >= 4:
        _e1082_str = str(struct.unpack("!I", _e1082_b[:4])[0])

    # Decode Ericsson AVP 1075 (SCAP_Other_Party_Info) – grouped sub-AVPs:
    #   1076 = type, 1077 = nature, 1078 = data  (all Ericsson vnd=193)
    _e1075_type = _e1075_nature = _e1075_data = ""
    _e1075_b = find_avp(avps, 1075, vendor_id=193)
    if _e1075_b:
        _e1075_inner = decode_avps(_e1075_b)
        _t_b = find_avp(_e1075_inner, 1076, vendor_id=193)
        _n_b = find_avp(_e1075_inner, 1077, vendor_id=193)
        _d_b = find_avp(_e1075_inner, 1078, vendor_id=193)
        if _t_b and len(_t_b) >= 4:
            _e1075_type   = str(struct.unpack("!I", _t_b[:4])[0])
        if _n_b and len(_n_b) >= 4:
            _e1075_nature = str(struct.unpack("!I", _n_b[:4])[0])
        if _d_b:
            _e1075_data   = _avp_str_val(_d_b)

    # Build RSU / USU display
    if cc_req_type in (2, 3):
        _rsu_usu_key = "CC_SERVICE_SPECIFIC_UNITS_USED"
        _rsu_usu_val = str(used_units)
    else:
        _rsu_usu_key = "CC_SERVICE_SPECIFIC_UNITS"
        _rsu_usu_val = str(req_units)

    # Termination-Cause
    _tc_str = ""
    if cc_req_type == 3:
        _tc_b2 = find_avp(avps, 295)
        if _tc_b2:
            _tc2 = struct.unpack("!I", _tc_b2)[0]
            _tc_str = f",<TERMINATION_CAUSE>=<{_tc2}:{_ENUM[295].get(_tc2,'UNKNOWN')}>"

    # Application-Id label (app_id from header)
    _app_label = {0:"Common",4:"Credit-Control",16777217:"3GPP-Sh",
                  16777238:"3GPP-Gy",4294967295:"Relay"}.get(app_id, str(app_id))

    # Build parts list in the exact order from the example
    _parts = [
        f"command_code=<Credit_Control>",
        f"application_id=<{_app_label}>",
        f"hop_id=<{hop_id}>",
        f"end_id=<{end_id}>",
        f"<SESSION_ID>=<{session_id}>",
        f"<ORIGIN_REALM>=<{orig_realm}>",
        f"<ORIGIN_HOST>=<{orig_host}>",
        f"<DESTINATION_REALM>=<{dest_realm}>",
        f"<DESTINATION_HOST>=<{dest_host}>",
        f"<AUTH_APPLICATION_ID>=<{app_id}>",
        f"<SERVICE_CONTEXT_ID>=<{svc_ctx}>",
        f"<ORIGIN_STATE_ID>=<{orig_state}>",
        f"<CC_REQUEST_TYPE>=<{cc_req_type}:{type_name}_REQUEST>" if not type_name.endswith("_REQUEST") else f"<CC_REQUEST_TYPE>=<{cc_req_type}:{type_name}>",
        f"<{_rsu_usu_key}>=<{_rsu_usu_val}>",
        f"<CC_REQUEST_NUMBER>=<{cc_req_num}>",
        f"<EVENT_TIMESTAMP>=<{event_ts_b.hex() if event_ts_b else 'N/A'}>",
        f"<3GPP_MS_TIMEZONE>=<{tz_str}>",
        f"<MULTIPLE_SERVICES_INDICATOR>=<{msi}>",
        f"<SERVICE_IDENTIFIER>=<{struct.unpack('!I', find_avp(avps,439))[0] if find_avp(avps,439) else 0}>",
    ]
    if _e1074_str:
        _parts.append(f"<ERICSSON_SCAP_Location_Info>=<{_e1074_str}>")
    _parts += [
        f"<SUBSCRIPTION_ID_TYPE>=<{sub_type}>",
        f"<SUBSCRIPTION_ID_DATA>=<{msisdn}>",
    ]
    if _e1082_str:
        _parts.append(f"<ERICSSON_SCAP_Tariff_Class>=<{_e1082_str}>")
    if _e1075_type:
        _parts.append(f"<ERICSSON_SCAP_Other_Party_Id_Type>=<{_e1075_type}>")
    if _e1075_nature:
        _parts.append(f"<ERICSSON_SCAP_Other_Party_Id_Nature>=<{_e1075_nature}>")
    if _e1075_data:
        _parts.append(f"<ERICSSON_SCAP_Other_Party_Id_Data>=<{_e1075_data}>")
    for _spt, _spv in _svc_param_pairs:
        _parts.append(f"<SERVICE_PARAMETER_TYPE>=<{_spt}>")
        _parts.append(f"<SERVICE_PARAMETER_VALUE>=<{_spv}>")
    if _tc_str:
        # already formatted with leading comma
        _parts.append(_tc_str.lstrip(","))

    log.info(">>> CCR  %s", ",".join(_parts))

    # ========================================================================
    # Decision logic
    # ========================================================================
    result_code   = RC["SUCCESS"]
    grant_time    = 100
    error_message = "Undef"

    # 1. Error injection rules (highest priority)
    injected = _apply_error_rules(msisdn, session_id, cc_req_type)
    if injected:
        result_code   = injected["result_code"]
        grant_time    = injected["grant_time"]
        error_message = injected["error_message"]
        log.warning("  [INJECT] %s  rc=%d (%s)  grant=%d",
                    injected["description"], result_code,
                    RC_NAMES.get(result_code, "?"), grant_time)
    else:
        # 2. Normal session state machine
        if cc_req_type == 1:          # INITIAL
            sessions.initial(session_id, msisdn)

        elif cc_req_type == 2:        # UPDATE
            remaining = sessions.update(session_id, used_units)
            if remaining == 0:
                result_code   = RC["CREDIT_LIMIT_REACHED"]
                grant_time    = 0
                error_message = "Credit exhausted"

        elif cc_req_type == 3:        # TERMINATION
            sessions.terminate(session_id, used_units)

    # Build response
    resp = build_cca(hop_id, end_id,
                     session_id_b, cc_req_type, cc_req_num,
                     event_ts_b,
                     result_code   = result_code,
                     grant_time    = grant_time,
                     error_message = error_message)

    rc_name = RC_NAMES.get(result_code, str(result_code))
    log.info("<<< CCA  %-11s rc=%d (%s)  grant=%ds  msisdn=%-14s sid=%s",
             type_name, result_code, rc_name, grant_time, msisdn, session_id)
    return resp


DISPATCH = {
    CMD_CER: handle_cer,
    CMD_DWR: handle_dwr,
    CMD_DPR: handle_dpr,
    CMD_CCR: handle_ccr,
}


# ============================================================================
# TCP server
# ============================================================================

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by peer")
        buf += chunk
    return buf


def client_handler(conn: socket.socket, addr):
    peer = f"{addr[0]}:{addr[1]}"
    log.info("=" * 70)
    log.info("CONNECT  peer=%s", peer)
    try:
        while True:
            raw_hdr = recv_exact(conn, 20)
            hdr = parse_header(raw_hdr)
            if hdr is None:
                log.warning("Malformed 20-byte header from %s", peer)
                break

            version, length, flags, cmd, app_id, hop_id, end_id = hdr
            body_len = length - 20
            if body_len < 0:
                log.warning("Negative body length from %s", peer)
                break

            body = recv_exact(conn, body_len) if body_len > 0 else b""

            if not (flags & FLAG_REQUEST):
                log.debug("  Ignoring unsolicited Answer cmd=%d", cmd)
                continue

            handler = DISPATCH.get(cmd)
            if handler:
                try:
                    response = handler(hdr, body)
                    conn.sendall(response)
                except Exception as exc:
                    log.error("Handler error cmd=%d: %s", cmd, exc)
                    traceback.print_exc()
            else:
                log.warning("UNHANDLED cmd=%d flags=0x%02x from %s", cmd, flags, peer)

    except ConnectionError as exc:
        log.info("DISCONNECT  peer=%s  reason=%s", peer, exc)
    except Exception as exc:
        log.error("Unexpected error peer=%s: %s", peer, exc)
        traceback.print_exc()
    finally:
        conn.close()
        log.info("CLOSED  peer=%s", peer)


def run_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((SERVER_HOST, SERVER_PORT))
    srv.listen(32)
    log.info("=" * 70)
    log.info("Diameter Server  -  started")
    log.info("  Listen        : %s:%d (TCP)", SERVER_HOST, SERVER_PORT)
    log.info("  Origin-Host   : %s", ORIGIN_HOST)
    log.info("  Origin-Realm  : %s", ORIGIN_REALM)
    log.info("  Vendor-Id     : %d  (Ericsson)", VENDOR_ID)
    log.info("  Auth-App-Id   : %d  (Diameter Credit-Control)", AUTH_APP_ID)
    if ERROR_RULES:
        log.info("  Error rules   : %d active", len(ERROR_RULES))
        for i, r in enumerate(ERROR_RULES):
            log.info("    [%d] %-40s -> result=%d (%s)",
                     i, r.get("description", "(no description)"),
                     r["result_code"], RC_NAMES.get(r["result_code"], "?"))
    else:
        log.info("  Error rules   : none (edit ERROR_RULES to add)")
    log.info("=" * 70)
    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=client_handler, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        log.info("Server shutting down.")
    finally:
        srv.close()



# ============================================================================
# Entry point
# ============================================================================

if __name__ == "__main__":
    run_server()
