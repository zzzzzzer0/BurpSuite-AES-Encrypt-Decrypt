#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Burp Suite AES Encrypt/Decrypt Plugin
=====================================
A universal Burp Suite extension for automatic AES encryption/decryption
of HTTP traffic. Supports multiple modes (CBC/ECB/CFB/OFB), padding schemes
(ZeroPadding/PKCS5Padding/NoPadding), and encodings (Base64/Hex).

Features:
  - GUI Config tab: set key/IV/mode/padding/encoding on the fly
  - Auto-decrypt: transparently decrypts responses in Proxy history
  - Auto-encrypt: encrypts plaintext request bodies before sending
  - Editor Tab: view/edit decrypted data in Repeater, changes auto-encrypted on send
  - Right-click menu: encrypt/decrypt selected text

Load: Burp -> Extender -> Add -> Extension Type: Python -> select this file
"""

from burp import IBurpExtender
from burp import ITab
from burp import IMessageEditorTabFactory
from burp import IMessageEditorTab
from burp import IContextMenuFactory
from burp import IHttpListener
from javax.crypto import Cipher
from javax.crypto.spec import SecretKeySpec
from javax.crypto.spec import IvParameterSpec
from javax.swing import JMenuItem, JOptionPane, JPanel, JTextArea, JScrollPane
from javax.swing import JButton, JLabel, JTextField, JComboBox, BoxLayout, Box, BorderFactory
from java.awt import BorderLayout, FlowLayout, Toolkit, Font, Dimension, Color, GraphicsEnvironment
from java.awt.datatransfer import StringSelection
from java.util import ArrayList
import base64
import binascii
import traceback
import re

# ==========================================
# 1. Configuration (modifiable via Config Tab)
# ==========================================
class Config:
    HOST = ""               # Target host filter (leave empty for all hosts)
    KEY = ""                # AES key (16/24/32 bytes)
    IV  = ""                # AES IV (not used in ECB mode)
    MODE = "CBC"            # CBC / ECB / CFB / OFB
    PADDING = "ZeroPadding" # ZeroPadding / PKCS5Padding / NoPadding
    ENCODING = "Base64"     # Base64 / Hex

# ==========================================
# 2. Cross-platform CJK font detection
# ==========================================
def _detect_cjk_font(style, size):
    available = set(GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames())
    candidates = [
        "PingFang SC", "Heiti SC", "STHeiti", "PingFang HK", "Apple LiGothic",
        "Microsoft YaHei", "SimSun", "SimHei", "FangSong", "KaiTi",
        "WenQuanYi Micro Hei", "Noto Sans CJK SC", "Noto Sans CJK TC",
        "Droid Sans Fallback", "Source Han Sans CN",
    ]
    for name in candidates:
        if name in available:
            return Font(name, style, size)
    return Font("SansSerif", style, size)

FONT        = _detect_cjk_font(Font.PLAIN, 13)
TITLE_FONT  = _detect_cjk_font(Font.BOLD, 15)
BUTTON_FONT = _detect_cjk_font(Font.PLAIN, 12)

# ====== UI Labels ======
L_ENCRYPT_MENU    = u"AES Encrypt"
L_DECRYPT_MENU    = u"AES Decrypt"
L_TAB_CAPTION     = u"AES Decrypt/Encrypt"
PLUGIN_NAME       = u"AES Universal Encryptor"


# ==========================================
# 3. Crypto logic
# ==========================================
def clean_quotes(text):
    text = text.strip()
    if text.startswith('"') and text.endswith('"'):
        return text[1:-1]
    return text

def get_cipher_string():
    pad = Config.PADDING
    if pad == "ZeroPadding":
        pad = "NoPadding"
    return "AES/" + Config.MODE + "/" + pad

def aes_encrypt(plaintext_bytes):
    key_bytes = Config.KEY.encode("utf-8")
    key_spec = SecretKeySpec(key_bytes, "AES")
    cipher = Cipher.getInstance(get_cipher_string())

    if Config.MODE in ["CBC", "CFB", "OFB"]:
        iv_bytes  = Config.IV.encode("utf-8")
        iv_spec  = IvParameterSpec(iv_bytes)
        cipher.init(Cipher.ENCRYPT_MODE, key_spec, iv_spec)
    else:
        cipher.init(Cipher.ENCRYPT_MODE, key_spec)

    if Config.PADDING == "ZeroPadding":
        pad_len = (16 - len(plaintext_bytes) % 16) % 16
        plaintext_bytes += b"\x00" * pad_len

    encrypted = cipher.doFinal(plaintext_bytes)
    if Config.ENCODING == "Hex":
        return binascii.hexlify(encrypted).upper()
    return base64.b64encode(encrypted)


def aes_decrypt(ciphertext_str):
    ciphertext_str = clean_quotes(ciphertext_str)
    if Config.ENCODING == "Hex":
        ciphertext = binascii.unhexlify(ciphertext_str)
    else:
        ciphertext = base64.b64decode(ciphertext_str)

    key_bytes = Config.KEY.encode("utf-8")
    key_spec = SecretKeySpec(key_bytes, "AES")
    cipher = Cipher.getInstance(get_cipher_string())

    if Config.MODE in ["CBC", "CFB", "OFB"]:
        iv_bytes  = Config.IV.encode("utf-8")
        iv_spec  = IvParameterSpec(iv_bytes)
        cipher.init(Cipher.DECRYPT_MODE, key_spec, iv_spec)
    else:
        cipher.init(Cipher.DECRYPT_MODE, key_spec)

    plaintext = cipher.doFinal(ciphertext)
    plaintext = "".join([chr(b & 0xFF) for b in plaintext])
    if Config.PADDING == "ZeroPadding":
        return plaintext.rstrip("\x00")
    return plaintext

def looks_like_encrypted(data):
    if not data: return False
    try:
        text = clean_quotes(data)
        if not text: return False
        if Config.ENCODING == "Hex":
            if not re.match(r'^[A-Fa-f0-9]+\Z', text): return False
            decoded = binascii.unhexlify(text)
        else:
            if not re.match(r'^[A-Za-z0-9+/=]+\Z', text): return False
            decoded = base64.b64decode(text)
        return len(decoded) >= 16 and len(decoded) % 16 == 0
    except:
        return False

def looks_like_json(data):
    try:
        s = data.strip()
        return (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]"))
    except: return False

def get_body_offset(request):
    body_start = request.find("\r\n\r\n")
    if body_start == -1:
        body_start = request.find("\n\n")
        if body_start == -1: return len(request)
        return body_start + 2
    return body_start + 4

def chunked_decode(data):
    result = ""
    pos = 0
    while pos < len(data):
        line_end = data.find("\r\n", pos)
        if line_end == -1: break
        try: chunk_size = int(data[pos:line_end], 16)
        except: break
        if chunk_size == 0: break
        pos = line_end + 2
        result += data[pos:pos + chunk_size]
        pos += chunk_size + 2
    return result

def get_response_body_offset(response_bytes):
    data = response_bytes.tostring()
    body_start = data.find("\r\n\r\n")
    is_chunked = False
    if body_start == -1:
        body_start = data.find("\n\n")
        if body_start == -1: return len(data), False
        body_start += 2
    else:
        body_start += 4
    headers = data[:body_start].lower()
    is_chunked = "transfer-encoding: chunked" in headers
    return body_start, is_chunked


# ==========================================
# 4. Config Tab (Burp Suite Tab)
# ==========================================
class ConfigTab(ITab):
    def __init__(self, callbacks):
        self._callbacks = callbacks
        self.panel = JPanel()
        self.panel.setLayout(BoxLayout(self.panel, BoxLayout.Y_AXIS))
        self.panel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20))

        lbl_title = JLabel(u"AES Encrypt/Decrypt Configuration")
        lbl_title.setFont(TITLE_FONT)
        lbl_title.setForeground(Color(226, 90, 43))
        self._add_row(lbl_title)
        self.panel.add(Box.createRigidArea(Dimension(0, 20)))

        self.txt_host = self._create_input_row(u"Target Host (filter):", Config.HOST, 300)
        self.txt_key = self._create_input_row(u"AES Key (16/24/32 bytes):", Config.KEY, 300)
        self.txt_iv = self._create_input_row(u"AES IV (leave empty for ECB):", Config.IV, 300)

        self.cb_mode = JComboBox(["CBC", "ECB", "CFB", "OFB"])
        self.cb_mode.setSelectedItem(Config.MODE)
        self._create_combo_row(u"Cipher Mode:", self.cb_mode)

        self.cb_pad = JComboBox(["ZeroPadding", "PKCS5Padding", "NoPadding"])
        self.cb_pad.setSelectedItem(Config.PADDING)
        self._create_combo_row(u"Padding:", self.cb_pad)

        self.cb_enc = JComboBox(["Base64", "Hex"])
        self.cb_enc.setSelectedItem(Config.ENCODING)
        self._create_combo_row(u"Cipher Encoding:", self.cb_enc)

        self.panel.add(Box.createRigidArea(Dimension(0, 20)))

        btn_save = JButton(u"Save & Apply", actionPerformed=self.save_config)
        btn_save.setFont(TITLE_FONT)
        btn_save.setBackground(Color(226, 90, 43))
        btn_save.setForeground(Color.WHITE)
        self._add_row(btn_save)

    def _create_input_row(self, label_text, default_val, width):
        row = JPanel(FlowLayout(FlowLayout.LEFT))
        lbl = JLabel(label_text)
        lbl.setPreferredSize(Dimension(180, 25))
        lbl.setFont(FONT)
        txt = JTextField(default_val)
        txt.setPreferredSize(Dimension(width, 25))
        txt.setFont(FONT)
        row.add(lbl)
        row.add(txt)
        self.panel.add(row)
        return txt

    def _create_combo_row(self, label_text, combo_box):
        row = JPanel(FlowLayout(FlowLayout.LEFT))
        lbl = JLabel(label_text)
        lbl.setPreferredSize(Dimension(180, 25))
        lbl.setFont(FONT)
        combo_box.setPreferredSize(Dimension(150, 25))
        combo_box.setFont(FONT)
        row.add(lbl)
        row.add(combo_box)
        self.panel.add(row)

    def _add_row(self, component):
        row = JPanel(FlowLayout(FlowLayout.LEFT))
        row.add(component)
        self.panel.add(row)

    def save_config(self, event):
        Config.HOST = self.txt_host.getText().strip()
        Config.KEY = self.txt_key.getText().strip()
        Config.IV = self.txt_iv.getText().strip()
        Config.MODE = self.cb_mode.getSelectedItem()
        Config.PADDING = self.cb_pad.getSelectedItem()
        Config.ENCODING = self.cb_enc.getSelectedItem()
        JOptionPane.showMessageDialog(self.panel, u"Configuration saved! New settings applied immediately.\n\nTip: refresh or resend packets in history to apply new config.")

    def getTabCaption(self):
        return u"AES Config"

    def getUiComponent(self):
        return self.panel


# ==========================================
# 5. Context Menu & Editor Tab
# ==========================================
class AesContextMenu(IContextMenuFactory):
    def createMenuItems(self, invocation):
        selected = invocation.getSelectedMessages()
        if not selected: return None
        menu = []
        btn1 = JMenuItem(L_ENCRYPT_MENU, actionPerformed=lambda e: self._handle(invocation, True))
        btn2 = JMenuItem(L_DECRYPT_MENU, actionPerformed=lambda e: self._handle(invocation, False))
        btn1.setFont(BUTTON_FONT)
        btn2.setFont(BUTTON_FONT)
        menu.append(btn1)
        menu.append(btn2)
        return menu

    def _handle(self, invocation, is_encrypt):
        sel_bounds = invocation.getSelectionBounds()
        if sel_bounds:
            msg = invocation.getSelectedMessages()[0]
            raw = msg.getRequest() if invocation.getInvocationContext() in [0, 1] else msg.getResponse()
            if raw:
                text = raw[sel_bounds[0]:sel_bounds[1]].tostring()
                try:
                    res = aes_encrypt(clean_quotes(text).encode("utf-8")) if is_encrypt else aes_decrypt(text).decode("utf-8", "replace")
                    Toolkit.getDefaultToolkit().getSystemClipboard().setContents(StringSelection(res), None)
                    JOptionPane.showMessageDialog(None, u"Copied to clipboard:\n" + res[:500])
                except Exception as e:
                    JOptionPane.showMessageDialog(None, "Error: " + str(e))

class AesEditorTabFactory(IMessageEditorTabFactory):
    def createNewInstance(self, controller, editable):
        return AesEditorTab(controller, editable)

class AesEditorTab(IMessageEditorTab):
    def __init__(self, controller, editable):
        self._controller = controller
        self._editable = editable
        self._txt_input = None
        self._current_message = None
        self._is_request = True
        self._modified = False
        self._ui_component = None
        self._mode_label = None

    def getTabCaption(self):
        return L_TAB_CAPTION

    def getUiComponent(self):
        if self._ui_component is not None: return self._ui_component
        panel = JPanel(BorderLayout())
        top_panel = JPanel(FlowLayout(FlowLayout.LEFT))

        self._mode_label = JLabel(" ")
        self._mode_label.setFont(FONT)
        top_panel.add(self._mode_label)

        btn_enc = JButton(u"Encrypt", actionPerformed=self._encrypt)
        btn_dec = JButton(u"Decrypt", actionPerformed=self._decrypt)
        btn_copy = JButton(u"Copy", actionPerformed=self._copy)
        btn_enc.setFont(BUTTON_FONT)
        btn_dec.setFont(BUTTON_FONT)
        btn_copy.setFont(BUTTON_FONT)

        top_panel.add(btn_enc)
        top_panel.add(btn_dec)
        top_panel.add(btn_copy)
        panel.add(top_panel, BorderLayout.NORTH)

        self._txt_input = JTextArea()
        self._txt_input.setFont(FONT)
        panel.add(JScrollPane(self._txt_input), BorderLayout.CENTER)

        self._ui_component = panel
        return self._ui_component

    def _encrypt(self, e):
        text = self._txt_input.getText()
        if text:
            try:
                self._txt_input.setText(aes_encrypt(text.encode("utf-8")))
                self._modified = True
                self._mode_label.setText(u"[Encrypted]")
            except Exception as ex:
                JOptionPane.showMessageDialog(None, str(ex))

    def _decrypt(self, e):
        text = self._txt_input.getText().strip()
        if text:
            try:
                self._txt_input.setText(aes_decrypt(text).decode("utf-8", "replace"))
                self._mode_label.setText(u"[Decrypted]")
            except Exception as ex:
                JOptionPane.showMessageDialog(None, str(ex))

    def _copy(self, e):
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(StringSelection(self._txt_input.getText()), None)

    def isEnabled(self, content, isRequest):
        if content is None: return False
        data = content.tostring()
        if isRequest:
            m = re.search(r'(?i)Host:\s*([^\r\n]+)', data)
            host = m.group(1).strip() if m else ""
            return Config.HOST in host if Config.HOST else True
        return True

    def setMessage(self, content, isRequest):
        self._current_message = content
        self._modified = False
        self._is_request = isRequest
        if content is None:
            self._txt_input.setText("")
            return

        data = content.tostring()
        if isRequest:
            body = data[get_body_offset(data):].strip()
            if looks_like_encrypted(body):
                try:
                    self._txt_input.setText(aes_decrypt(body).decode("utf-8", "replace"))
                    self._mode_label.setText(u"[Request - Auto-Decrypted]")
                except:
                    self._txt_input.setText(body)
            else:
                self._txt_input.setText(body)
                self._mode_label.setText(u"[Request - Plaintext]")
        else:
            offset, is_chunked = get_response_body_offset(content)
            body = data[offset:]
            if is_chunked: body = chunked_decode(body)
            body = body.strip()

            if looks_like_encrypted(body):
                try:
                    self._txt_input.setText(aes_decrypt(body).decode("utf-8", "replace"))
                    self._mode_label.setText(u"[Response - Auto-Decrypted]")
                except:
                    self._txt_input.setText(body)
            else:
                self._txt_input.setText(body)
                self._mode_label.setText(u"[Response - Plaintext]")

    def getMessage(self):
        if not self._modified and self._txt_input.getText() == "":
            return self._current_message

        text = self._txt_input.getText().strip()
        data = self._current_message.tostring()

        if self._is_request:
            headers = data[:get_body_offset(data)]
            if looks_like_json(text):
                try:
                    return (headers + aes_encrypt(text.encode("utf-8"))).encode("utf-8")
                except: pass
            return (headers + text.encode("utf-8")).encode("utf-8")
        else:
            return self._current_message

    def isModified(self):
        return self._modified

    def getSelectedData(self):
        return self._txt_input.getSelectedText().encode("utf-8") if self._txt_input.getSelectedText() else None


# ==========================================
# 6. Burp Entry & HTTP Listener
# ==========================================
class BurpExtender(IBurpExtender, IHttpListener):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()

        callbacks.setExtensionName(PLUGIN_NAME)
        callbacks.addSuiteTab(ConfigTab(callbacks))
        callbacks.registerHttpListener(self)
        callbacks.registerContextMenuFactory(AesContextMenu())
        callbacks.registerMessageEditorTabFactory(AesEditorTabFactory())

        print("[+] AES Universal Encryptor loaded successfully!")
        print("[!] Go to 'AES Config' tab to configure key/IV/mode/padding.")

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        httpService = messageInfo.getHttpService()
        if not httpService: return

        if Config.HOST and Config.HOST not in httpService.getHost():
            return

        if messageIsRequest:
            req_bytes = messageInfo.getRequest()
            if not req_bytes: return
            analyzed = self._helpers.analyzeRequest(req_bytes)
            body = req_bytes.tostring()[analyzed.getBodyOffset():].strip()

            if body and not looks_like_encrypted(body):
                try:
                    new_body = self._helpers.stringToBytes(aes_encrypt(body.encode("utf-8")))
                    messageInfo.setRequest(self._helpers.buildHttpMessage(analyzed.getHeaders(), new_body))
                except: pass
        else:
            res_bytes = messageInfo.getResponse()
            if not res_bytes: return
            analyzed = self._helpers.analyzeResponse(res_bytes)
            body = res_bytes.tostring()[analyzed.getBodyOffset():]

            headers = analyzed.getHeaders()
            clean_headers = ArrayList()
            is_chunked = False
            for h in headers:
                if "transfer-encoding:" in h.lower() and "chunked" in h.lower():
                    is_chunked = True
                else:
                    clean_headers.add(h)

            if is_chunked: body = chunked_decode(body)
            body = body.strip()

            if looks_like_encrypted(body):
                try:
                    new_body = self._helpers.stringToBytes(aes_decrypt(body))
                    messageInfo.setResponse(self._helpers.buildHttpMessage(clean_headers, new_body))
                except: pass
