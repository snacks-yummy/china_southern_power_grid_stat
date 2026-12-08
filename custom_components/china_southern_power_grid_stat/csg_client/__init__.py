# -*- coding: utf-8 -*-
"""
Implementations of CSG's Web API
this library is synchronous - since the updates are not frequent (12h+)
and each update only contains a few requests
"""
from __future__ import annotations

import datetime
import json
import logging
import random
import time
from base64 import b64decode, b64encode
from copy import copy
from hashlib import md5
from typing import Any

import requests
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA

from .const import *

_LOGGER = logging.getLogger(__name__)


class CSGAPIError(Exception):
    """Generic API errors"""

    def __init__(self, sta: str, msg: str | None = None) -> None:
        """sta: status code, msg: message"""
        Exception.__init__(self)
        self.sta = sta
        self.msg = msg

    def __str__(self):
        return f"<CSGAPIError sta={self.sta} message={self.msg}>"


class CSGHTTPError(CSGAPIError):
    """Unexpected HTTP status code (!=200)"""

    def __init__(self, code: int) -> None:
        CSGAPIError.__init__(self, sta=f"HTTP{code}")
        self.status_code = code

    def __str__(self) -> str:
        return f"<CSGHTTPError code={self.status_code}>"


class InvalidCredentials(CSGAPIError):
    """Wrong username+password combination (RESP_STA_LOGIN_WRONG_CREDENTIAL)"""

    def __str__(self):
        return f"<CSGInvalidCredentials sta={self.sta} message={self.msg}>"


class NotLoggedIn(CSGAPIError):
    """Not logged in or login expired (RESP_STA_NO_LOGIN)"""

    def __str__(self):
        return f"<CSGNotLoggedIn sta={self.sta} message={self.msg}>"


class QrCodeExpired(Exception):
    """QR code has expired"""


def generate_qr_login_id():
    """
    Generate a unique id for qr code login
    word-by-word copied from js code
    """
    rand_str = f"{int(time.time() * 1000)}{random.random()}"
    return md5(rand_str.encode()).hexdigest()


def encrypt_credential(password: str) -> str:
    """Use RSA+pubkey to encrypt password"""
    rsa_key = RSA.import_key(b64decode(CREDENTIAL_PUBKEY))
    credential_cipher = PKCS1_v1_5.new(rsa_key)
    encrypted_pwd = credential_cipher.encrypt(password.encode("utf8"))
    return b64encode(encrypted_pwd).decode()


def encrypt_params(params: dict) -> str:
    """Decrypt response message using AES with KEY, IV"""
    json_cipher = AES.new(PARAM_KEY, AES.MODE_CBC, PARAM_IV)

    def pad(content: str) -> str:
        return content + (16 - len(content) % 16) * "\x00"

    json_str = json.dumps(params, ensure_ascii=False, separators=(",", ":"))
    encrypted = json_cipher.encrypt(pad(json_str).encode("utf8"))
    return b64encode(encrypted).decode()


def decrypt_params(encrypted: str) -> dict:
    """Encrypt request message using AES with KEY, IV"""
    json_cipher = AES.new(PARAM_KEY, AES.MODE_CBC, PARAM_IV)
    decrypted = json_cipher.decrypt(b64decode(encrypted))
    # remove padding
    params = json.loads(decrypted.decode().strip("\x00"))
    return params


class CSGElectricityAccount:
    """Represents one electricity account, identified by account number (缴费号)"""

    def __init__(
        self,
        account_number: str | None = None,
        area_code: str | None = None,
        ele_customer_id: str | None = None,
        metering_point_id: str | None = None,
        metering_point_number: str | None = None,
        address: str | None = None,
        user_name: str | None = None,
    ) -> None:
        # the parameters are independent for each electricity account

        # the 16-digit billing number, as a unique identifier, not used in api for now
        self.account_number = account_number

        self.area_code = area_code

        # this may change on every login, alternative name in js code is `binding_id`
        self.ele_customer_id = ele_customer_id

        # in fact one account may have multiple metering points,
        # however for individual users there should only be one
        self.metering_point_id = metering_point_id
        self.metering_point_number = metering_point_number

        # for frontend display only
        self.address = address
        self.user_name = user_name

    def dump(self) -> dict[str, str]:
        """serialize this object"""
        return {
            ATTR_ACCOUNT_NUMBER: self.account_number,
            ATTR_AREA_CODE: self.area_code,
            ATTR_ELE_CUSTOMER_ID: self.ele_customer_id,
            ATTR_METERING_POINT_ID: self.metering_point_id,
            ATTR_METERING_POINT_NUMBER: self.metering_point_number,
            ATTR_ADDRESS: self.address,
            ATTR_USER_NAME: self.user_name,
        }

    @staticmethod
    def load(data: dict) -> CSGElectricityAccount:
        """deserialize this object"""
        for k in (
            ATTR_ACCOUNT_NUMBER,
            ATTR_AREA_CODE,
            ATTR_ELE_CUSTOMER_ID,
            ATTR_METERING_POINT_ID,
            ATTR_ADDRESS,
            ATTR_USER_NAME,
        ):
            if k not in data:
                raise ValueError(f"Missing key {k}")
        # ATTR_METERING_POINT_NUMBER is added in later version, skip check here
        # TODO: add ATTR_METERING_POINT_NUMBER to the check in the future
        account = CSGElectricityAccount(
            account_number=data[ATTR_ACCOUNT_NUMBER],
            area_code=data[ATTR_AREA_CODE],
            ele_customer_id=data[ATTR_ELE_CUSTOMER_ID],
            metering_point_id=data[ATTR_METERING_POINT_ID],
            metering_point_number=data.get(ATTR_METERING_POINT_NUMBER),
            address=data[ATTR_ADDRESS],
            user_name=data[ATTR_USER_NAME],
        )
        return account


class CSGClient:
    """
    Implementation of APIs from CSG iOS app interface.
    Parameters and consts are from web app js, however, these interfaces are virtually the same

    Do not call any functions starts with _api unless you are certain about what you're doing

    How to use:
    First call one of the functions to login (see example code)
    Then call `CSGClient.initialize` *important
    To get all linked electricity accounts, call `get_all_electricity_accounts`
    Use the account objects to call the utility functions and wrapped api functions
    """

    def __init__(
        self,
        auth_token: str | None = None,
    ) -> None:
        self._session: requests.Session = requests.Session()
        self._common_headers = {
            "Host": "95598.csg.cn",
            "Content-Type": "application/json;charset=utf-8",
            "Origin": "file://",
            HEADER_X_AUTH_TOKEN: "",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Accept": "application/json, text/plain, */*",
            "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko)",
            HEADER_CUST_NUMBER: "",
            "Accept-Language": "zh-CN,cn;q=0.9",
        }

        self.auth_token = auth_token

        # identifier, need to be set in initialize()
        self.customer_number = None

    # begin internal utility functions
    def _make_request(
        self,
        path: str,
        payload: dict | None,
        with_auth: bool = True,
        method: str = "POST",
        custom_headers: dict | None = None,
        base_path: str = BASE_PATH_APP,
    ):
        """
        Function to make the http request to api endpoints
        can automatically add authentication header(s)
        """
        _LOGGER.debug(
            "_make_request: %s, data=%s, auth=%s, method=%s",
            path,
            payload,
            with_auth,
            method,
        )
        url = base_path + path
        headers = copy(self._common_headers)
        if custom_headers:
            for _k, _v in custom_headers.items():
                headers[_k] = _v
        if with_auth:
            headers[HEADER_X_AUTH_TOKEN] = self.auth_token
            headers[HEADER_CUST_NUMBER] = self.customer_number
        if method == "POST":
            response = self._session.post(url, json=payload, headers=headers)
            if response.status_code != 200:
                _LOGGER.error(
                    "API call %s returned status code %d", path, response.status_code
                )
                raise CSGHTTPError(response.status_code)

            json_str = response.content.decode("utf-8", errors="ignore")
            json_str = json_str[json_str.find("{") : json_str.rfind("}") + 1]
            json_data = json.loads(json_str)
            response_data = json_data
            _LOGGER.debug(
                "_make_request: %s, response: %s",
                path,
                json.dumps(response_data, ensure_ascii=False),
            )

            # headers need to be returned since they may contain additional data
            return response.headers, response_data

        raise NotImplementedError()

    def _handle_unsuccessful_response(self, api_path: str, response_data: dict):
        """Handles sta=!RESP_STA_SUCCESS"""
        _LOGGER.debug(
            "Account customer number: %s, unsuccessful response while calling %s: %s",
            self.customer_number,
            api_path,
            response_data,
        )

        if response_data[JSON_KEY_STA] == RESP_STA_NO_LOGIN:
            raise NotLoggedIn(
                response_data[JSON_KEY_STA], response_data.get(JSON_KEY_MESSAGE)
            )
        raise CSGAPIError(
            response_data[JSON_KEY_STA], response_data.get(JSON_KEY_MESSAGE)
        )

    # end internal utility functions

    # begin raw api functions
    def api_send_login_sms(self, phone_no: str):
        """Send SMS verification code to phone_no
        Note this is not the function for login with SMS, it only requests to send the code
        """
        path = "center/sendMsg"
        payload = {
            JSON_KEY_AREA_CODE: AREACODE_FALLBACK,
            "phoneNumber": phone_no,
            "vcType": VERIFICATION_CODE_TYPE_LOGIN,
            "msgType": SEND_MSG_TYPE_VERIFICATION_CODE,
        }
        _, resp_data = self._make_request(path, payload, with_auth=False)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return True
        self._handle_unsuccessful_response(path, resp_data)

    def api_create_login_qr_code(
        self, channel: QRCodeType, login_id: str | None = None
    ) -> (str, str):
        """Request API to create a QR code for login
        Returns login_id and link to QR code image
        """
        path = "center/createLoginQrcode"

        login_id = login_id or generate_qr_login_id()
        payload = {
            JSON_KEY_AREA_CODE: AREACODE_FALLBACK,
            "channel": channel,
            # NOTE: this spell error is intentional
            "lgoinId": login_id,
        }
        _, resp_data = self._make_request(
            path, payload, with_auth=False, base_path=BASE_PATH_WEB
        )
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return login_id, resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_get_qr_login_status(self, login_id: str) -> (bool, str):
        """Get login status of the QR code"""
        path = "center/getLoginInfo"
        payload = {
            JSON_KEY_AREA_CODE: AREACODE_FALLBACK,
            # this one is the correct spelling
            "loginId": login_id,
        }
        resp_header, resp_data = self._make_request(
            path, payload, with_auth=False, base_path=BASE_PATH_WEB
        )
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return True, resp_header[HEADER_X_AUTH_TOKEN]
        if resp_data[JSON_KEY_STA] == RESP_STA_QR_NOT_SCANNED:
            return False, ""
        self._handle_unsuccessful_response(path, resp_data)

    def api_login_with_sms_code(self, phone_no: str, sms_code: str):
        """Login with phone number and SMS code"""
        path = "center/login"
        payload = {
            JSON_KEY_AREA_CODE: AREACODE_FALLBACK,
            JSON_KEY_ACCT_ID: phone_no,
            JSON_KEY_LOGON_CHAN: LOGON_CHANNEL_HANDHELD_HALL,
            JSON_KEY_CRED_TYPE: LOGIN_TYPE_PHONE_CODE,
            JSON_KEY_SMS_CODE: sms_code,
        }
        payload = {JSON_KEY_PARAM: encrypt_params(payload)}
        resp_header, resp_data = self._make_request(
            path, payload, with_auth=False, custom_headers={"need-crypto": "true"}
        )
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_header[HEADER_X_AUTH_TOKEN]
        self._handle_unsuccessful_response(path, resp_data)

    def api_login_with_password_and_sms_code(
        self, phone_no: str, password: str, sms_code: str
    ):
        """Login with phone number, SMS code and password"""
        path = "center/loginByPwdAndMsg"
        payload = {
            JSON_KEY_AREA_CODE: AREACODE_FALLBACK,
            JSON_KEY_ACCT_ID: phone_no,
            JSON_KEY_LOGON_CHAN: LOGON_CHANNEL_HANDHELD_HALL,
            JSON_KEY_CRED_TYPE: LOGIN_TYPE_PHONE_PWD_CODE,
            "credentials": encrypt_credential(password),
            JSON_KEY_SMS_CODE: sms_code,
            "checkPwd": True,
        }
        payload = {JSON_KEY_PARAM: encrypt_params(payload)}
        resp_header, resp_data = self._make_request(
            path, payload, with_auth=False, custom_headers={"need-crypto": "true"}
        )
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_header[HEADER_X_AUTH_TOKEN]
        if resp_data[JSON_KEY_STA] == RESP_STA_LOGIN_WRONG_CREDENTIAL:
            raise InvalidCredentials(
                resp_data[JSON_KEY_STA], resp_data.get(JSON_KEY_MESSAGE)
            )
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_authentication_result(self) -> dict[str, Any]:
        """Contains custNumber, used to verify login"""
        path = "user/queryAuthenticationResult"
        payload = None
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_get_user_info(self) -> dict[str, Any]:
        """Get account info"""
        path = "user/getUserInfo"
        payload = None
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_get_all_linked_electricity_accounts(self) -> list[dict[str, Any]]:
        """List all linked electricity accounts under this account"""
        path = "eleCustNumber/queryBindEleUsers"
        _, resp_data = self._make_request(path, {})
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            _LOGGER.debug(
                "Total %d users under this account", len(resp_data[JSON_KEY_DATA])
            )
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_get_metering_point(
        self,
        area_code: str,
        ele_customer_id: str,
    ) -> dict:
        """Get metering point id"""
        path = "charge/queryMeteringPoint"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            "eleCustNumberList": [
                {JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id), JSON_KEY_AREA_CODE: area_code}
            ],
        }
        # custom_headers = {"funid": "100t002"}
        custom_headers = {}
        _, resp_data = self._make_request(path, payload, custom_headers=custom_headers)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_day_electric_by_m_point(
        self,
        year: int,
        month: int,
        area_code: str,
        ele_customer_id: str,
        metering_point_id: str,
    ) -> dict:
        """get usage(kWh) by day in the given month"""
        path = "charge/queryDayElectricByMPoint"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
            JSON_KEY_YEAR_MONTH: f"{year}{month:02d}",
            JSON_KEY_METERING_POINT_ID: metering_point_id,
        }
        # custom_headers = {"funid": "100t002"}
        custom_headers = {}
        _, resp_data = self._make_request(path, payload, custom_headers=custom_headers)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_day_electric_charge_by_m_point(
        self,
        year: int,
        month: int,
        area_code: str,
        ele_customer_id: str,
        metering_point_id: str,
    ) -> dict:
        """get charge by day in the given month
        KNOWN BUG: this api call returns the daily cost data of year_month,
        but the ladder data will be this month's.
        this api call could take a long time to return (~30s)
        """
        path = "charge/queryDayElectricChargeByMPoint"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
            JSON_KEY_YEAR_MONTH: f"{year}{month:02d}",
            JSON_KEY_METERING_POINT_ID: metering_point_id,
        }
        # custom_headers = {"funid": "100t002"}  # TODO: what does this do? region?
        custom_headers = {}
        _, resp_data = self._make_request(path, payload, custom_headers=custom_headers)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_day_electric_and_temperature(
        self,
        year: int,
        month: int,
        area_code: str,
        ele_customer_id: str,
        metering_point_id: str,
    ) -> dict:
        """get power in kWh, hi/lo temperature by day in the given month"""
        path = "charge/queryDayElectricAndTemperature"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
            JSON_KEY_YEAR_MONTH: f"{year}{month:02d}",
            JSON_KEY_METERING_POINT_ID: metering_point_id,
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_electricity_calender(
        self,
        year: int,
        month: int,
        area_code: str,
        ele_customer_id: str,
        metering_point_id: str,
        metering_point_number: str,
    ) -> dict:
        """get power in kWh, hi/lo/avg temperature by day in the given month"""
        path = "charge/queryElectricityCalendar"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
            JSON_KEY_YEAR_MONTH: f"{year}{month:02d}",
            JSON_KEY_METERING_POINT_ID: metering_point_id,
            "deviceIdentif": metering_point_number,
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_ladder_valid_period(
        self, ele_customer_id: str, user_no: str
    ):
        """阶梯电价：用户阶梯有效期（2026-12-08 从南网在线 App 逆向发现）

        来源：App v5.0.10 离线包 tariff-policy 中
              queryUserValidPeriod({ eleCustId: bindingId, userNo: 户号 })
        注意：后端营销系统故障时返回 sta=02（Message part ...），
              与 queryDayElectricChargeByMPoint 同一根因。
        """
        path = "ladderRate/queryUserValidPeriod"
        payload = {
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
            "userNo": user_no,
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_account_surplus(self, area_code: str, ele_customer_id: str):
        """Contains: balance and arrears"""
        path = "charge/queryUserAccountNumberSurplus"
        payload = {JSON_KEY_AREA_CODE: area_code, JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id)}
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)


    def api_get_fee_analyze_details(
        self, year: int, area_code: str, ele_customer_id: str
    ):
        """
        Contains: year total kWh, year total charge, kWh/charge by month in current year
        """
        path = "charge/getAnalyzeFeeDetails"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            "electricityBillYear": year,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
            JSON_KEY_METERING_POINT_ID: None,  # this is set to null in api
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    # ==== 电费账单 PDF（2026-12-08 逆向突破）====
    # 参数经 App 离线包确认：{eleCustId, areaCode, electricityBillYearMonth}
    # 实测可取到 base64 PDF，内含阶梯电价三档数据。
    def api_query_elec_bill_pdf(
        self, area_code: str, ele_customer_id: str, year_month: str
    ) -> str | None:
        """取某月电费账单 PDF（返回 base64 字符串）"""
        path = "charge/selectElecBillDetailsGD"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
            "electricityBillYearMonth": year_month,
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] != RESP_STA_SUCCESS:
            return None
        bills = (resp_data.get(JSON_KEY_DATA) or {}).get("pdfBills") or []
        return bills[0].get("base64Pdf") if bills else None

    @staticmethod
    def parse_bill_ladder(pdf_b64: str) -> list[dict]:
        """从电费账单 PDF 解析阶梯电价三档数据。

        返回 [{"tier":1,"kwh":200.0,"price":0.59886875,"amount":119.77}, ...]
        实现：解压 PDF 内容流 → 提取 Tj 文本 → 按 "( 1 )" 标记定位三档。
        """
        import base64
        import re as _re
        import zlib as _zlib

        try:
            raw = base64.b64decode(pdf_b64)
        except Exception:
            return []
        streams = []
        for m in _re.finditer(rb"stream\r?\n(.*?)endstream", raw, _re.S):
            try:
                streams.append(_zlib.decompress(m.group(1)))
            except Exception:
                continue
        blob = b"".join(streams)

        def _dec(b: bytes) -> str:
            b = b.replace(b"\\(", b"(").replace(b"\\)", b")")
            if len(b) % 2 == 0:
                try:
                    t = b.decode("utf-16-be")
                    if all(32 <= ord(c) < 0x3000 for c in t):
                        return t
                except Exception:
                    pass
            try:
                t = b.decode("gbk")
                if any("\u4e00" <= c <= "\u9fff" for c in t):
                    return t
            except Exception:
                pass
            return b.decode("latin-1", "replace")

        texts = []
        for m in _re.finditer(rb"\(((?:\\.|[^\\()])*)\)\s*Tj", blob):
            texts.append(_dec(m.group(1)).replace("\x00", ""))

        rows = []
        for i, t in enumerate(texts):
            mt = _re.search(r"\(\s*([123])\s*\)", t)
            if not mt:
                continue
            tier = int(mt.group(1))
            nums = []
            for j in range(i + 1, min(i + 6, len(texts))):
                v = texts[j].strip()
                if _re.fullmatch(r"\d+(\.\d+)?", v):
                    nums.append(float(v))
                if len(nums) == 3:
                    break
            if len(nums) == 3:
                rows.append({"tier": tier, "kwh": nums[0],
                             "price": nums[1], "amount": nums[2]})
        return rows

    def get_bill_ladder(self, account: CSGElectricityAccount, year_month: str) -> dict | None:
        """取某月账单 PDF 并解析阶梯；失败返回 None"""
        try:
            pdf = self.api_query_elec_bill_pdf(
                account.area_code, account.ele_customer_id, year_month
            )
            if not pdf:
                return None
            rows = self.parse_bill_ladder(pdf)
            used = [r for r in rows if r["kwh"] > 0]
            if not used:
                return None
            cur = max(used, key=lambda r: r["tier"])
            # 阶梯基数（2026-12-08 由多个月账单反推确认）：
            #   广东居民阶梯电价按月、分季节
            #   夏季 5-10 月：1档 0-260，2档 260-600，3档 >600
            #   非夏季 11-4 月：1档 0-200，2档 200-400，3档 >400
            month_num = int(str(year_month)[4:6]) if len(str(year_month)) == 6 else 0
            summer = 5 <= month_num <= 10
            caps = (260.0, 600.0) if summer else (200.0, 400.0)
            total_kwh = sum(r["kwh"] for r in rows)
            cap = caps[0] if cur["tier"] == 1 else (caps[1] if cur["tier"] == 2 else None)
            remaining = round(cap - total_kwh, 2) if cap is not None else None
            return {"tier": cur["tier"], "price": cur["price"],
                    "remaining": remaining, "total_kwh": total_kwh, "rows": rows}
        except Exception:  # pylint: disable=broad-except
            return None

    def api_query_old_charge(
        self, area_code: str, ele_customer_id: str
    ) -> dict | None:
        """欠费明细查询（2026-12-08 从 App 逆向发现）

        sta=66 表示「无欠费信息」，返回 None。
        """
        path = "charge/queryOldCharge"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        return None

    def get_arrears_detail(self, account: CSGElectricityAccount) -> dict | None:
        """仅在存在欠费时调用；异常或无数据返回 None"""
        try:
            return self.api_query_old_charge(
                account.area_code, account.ele_customer_id
            )
        except Exception:  # pylint: disable=broad-except
            return None

    def api_query_lately_bill_elec(
        self, area_code: str, ele_customer_id: str
    ) -> dict:
        """最近一期已结算账单（2026-12-08 从南网在线 App 逆向发现）

        返回 electricityBillYearMonth / totalPower / receieElectricity /
        arrears / readingDate 等。不经过营销系统，稳定可用。
        """
        path = "charge/queryLatelyBillElec"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id),
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_day_electric_by_m_point_yesterday(
        self,
        area_code: str,
        ele_customer_id: str,
    ) -> dict:
        """Contains: power consumption(kWh) of yesterday"""
        path = "charge/queryDayElectricByMPointYesterday"
        payload = {JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id), JSON_KEY_AREA_CODE: area_code}
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_query_charges(self, area_code: str, ele_customer_id: str, _type="0"):
        """Contains: balance and arrears, metering points"""
        path = "charge/queryCharges"
        payload = {
            JSON_KEY_AREA_CODE: area_code,
            "eleModels": [
                {JSON_KEY_ELE_CUST_ID: self._cid(ele_customer_id), JSON_KEY_AREA_CODE: area_code}
            ],
            "type": _type,
        }
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    def api_logout(self, logon_chan: str, cred_type: LoginType) -> None:
        """logout"""
        path = "center/logout"
        payload = {JSON_KEY_LOGON_CHAN: logon_chan, JSON_KEY_CRED_TYPE: cred_type}
        _, resp_data = self._make_request(path, payload)
        if resp_data[JSON_KEY_STA] == RESP_STA_SUCCESS:
            return resp_data[JSON_KEY_DATA]
        self._handle_unsuccessful_response(path, resp_data)

    # end raw api functions

    # begin utility functions
    @staticmethod
    def load(data: dict[str, str]) -> CSGClient:
        """
        Restore the session info to client object
        The validity of the session won't be checked
        `initialize()` needs to be called for the client to be usable
        """
        for k in (ATTR_AUTH_TOKEN,):
            if not data.get(k):
                raise ValueError(f"missing parameter: {k}")
        client = CSGClient(
            auth_token=data[ATTR_AUTH_TOKEN],
        )
        return client

    def dump(self) -> dict[str, Any]:
        """Dump the session to dict"""
        return {
            ATTR_AUTH_TOKEN: self.auth_token,
        }

    def set_authentication_params(self, auth_token: str):
        """Set self.auth_token and client generated cookies"""
        self.auth_token = auth_token

    def _cid(self, ele_customer_id: str) -> str:
        """把【用电户号】映射为【bindingId】。
        2026-12-08 起南网把 eleCustId 的语义改成了 bindingId，
        直接传户号会报「用户编号不能为空 / 没有绑定户号」。
        """
        m = getattr(self, "_binding_map", None) or {}
        r = m.get(ele_customer_id, ele_customer_id)
        if r == ele_customer_id and ele_customer_id:
            # 兜底：配置里可能残留旧的 bindingId（8 位 base62），
            # 单账户场景下直接用当前唯一的 bindingId。
            if len(m) == 1:
                r = next(iter(m.values()))
                _LOGGER.debug("CSG _cid fallback: %s -> %s", ele_customer_id, r)
            else:
                _LOGGER.debug("CSG _cid miss: id=%s map=%s", ele_customer_id, m)
        return r

    def initialize(self):
        """Initialize the client"""
        resp_data = self.api_get_user_info()
        self.customer_number = resp_data[JSON_KEY_CUST_NUMBER]
        # 建立 户号 -> bindingId 映射（每次登录 bindingId 都会变，必须运行时获取）
        try:
            accts = self.api_get_all_linked_electricity_accounts() or []
            self._binding_map = {
                a.get("eleCustNumber"): a.get("bindingId")
                for a in accts
                if a.get("bindingId")
            }
            _LOGGER.debug("CSG binding map: %s", self._binding_map)
        except Exception as err:  # pylint: disable=broad-except
            _LOGGER.warning("build binding map failed: %s", err)
            self._binding_map = {}

    def verify_login(self) -> bool:
        """Verify validity of the session"""
        try:
            self.api_query_authentication_result()
        except NotLoggedIn:
            return False
        except CSGAPIError:
            # 本地补丁：非常规 sta（风控/接口变更）也视为校验不通过，而不是抛异常
            return False
        return True

    def logout(self, login_type: LoginType):
        """Logout and reset identifier, token etc."""
        self.api_logout(LOGON_CHANNEL_HANDHELD_HALL, login_type)
        self.auth_token = None
        self.customer_number = None

    # end utility functions

    # begin high-level api wrappers

    def get_all_electricity_accounts(self) -> list[CSGElectricityAccount]:
        """Get all electricity accounts linked to current account"""
        result = []
        ele_user_resp_data = self.api_get_all_linked_electricity_accounts()

        for item in ele_user_resp_data:
            metering_point_data = self.api_get_metering_point(
                item[JSON_KEY_AREA_CODE], item["bindingId"]
            )
            metering_point_id = metering_point_data[0][JSON_KEY_METERING_POINT_ID]
            metering_point_number = metering_point_data[0][
                JSON_KEY_METERING_POINT_NUMBER
            ]
            account = CSGElectricityAccount(
                account_number=item["eleCustNumber"],
                area_code=item[JSON_KEY_AREA_CODE],
                ele_customer_id=item["eleCustNumber"],  # 2026-12-08: 改用稳定户号，运行时再映射 bindingId
                metering_point_id=metering_point_id,
                metering_point_number=metering_point_number,
                address=item["eleAddress"],
                user_name=item["userName"],
            )
            result.append(account)
        return result

    def get_month_daily_usage_detail(
        self, account: CSGElectricityAccount, year_month: tuple[int, int]
    ) -> tuple[float, list[dict[str, str | float]]]:
        """Get daily usage of current month"""

        year, month = year_month

        resp_data = self.api_query_day_electric_by_m_point(
            year,
            month,
            account.area_code,
            account.ele_customer_id,
            account.metering_point_id,
        )
        month_total_kwh = float(resp_data["totalPower"])
        by_day = []
        for d_data in resp_data["result"]:
            by_day.append(
                {WF_ATTR_DATE: d_data["date"], WF_ATTR_KWH: float(d_data["power"])}
            )
        return month_total_kwh, by_day

    def get_month_daily_cost_detail(
        self, account: CSGElectricityAccount, year_month: tuple[int, int]
    ) -> tuple[float | None, float | None, dict, list[dict[str, str | float]]]:
        """Get the month's total cost from annual fee-analyze (getAnalyzeFeeDetails)."""
        year, month = year_month
        target = f"{year}-{month:02d}"

        resp_data = self.api_get_fee_analyze_details(
            year, account.area_code, account.ele_customer_id
        )

        month_total_cost = None
        month_total_kwh = None
        by_day = []
        for m_data in resp_data.get("electricAndChargeList", []):
            if str(m_data.get("yearMonth", "")) == target:
                if m_data.get("actualTotalAmount") is not None:
                    month_total_cost = float(m_data["actualTotalAmount"])
                if m_data.get("billingElectricity") is not None:
                    month_total_kwh = float(m_data["billingElectricity"])
                break

        # 2026-12-08：年度列表里查不到该月时（如 1 月要上一年 12 月），
        # 用「最近一期已结算账单」接口兜底（独立数据源，不走营销系统）
        if month_total_cost is None or month_total_kwh is None:
            try:
                lately = self.api_query_lately_bill_elec(
                    account.area_code, account.ele_customer_id
                )
                if str(lately.get("electricityBillYearMonth", "")) == f"{year}{month:02d}":
                    if month_total_cost is None and lately.get("receieElectricity") is not None:
                        month_total_cost = float(lately["receieElectricity"])
                    if month_total_kwh is None and lately.get("totalPower") is not None:
                        month_total_kwh = float(lately["totalPower"])
                    _LOGGER.debug(
                        "month %s filled from lately bill: %s / %s",
                        target, month_total_cost, month_total_kwh,
                    )
            except Exception as err:  # pylint: disable=broad-except
                _LOGGER.debug("lately bill fallback failed: %s", err)

        ladder = {
            WF_ATTR_LADDER: None,
            WF_ATTR_LADDER_START_DATE: None,
            WF_ATTR_LADDER_REMAINING_KWH: None,
            WF_ATTR_LADDER_TARIFF: None,
        }
        # 2026-12-08：阶梯数据从电费账单 PDF 解析（原有接口因营销系统故障不可用）
        if ladder[WF_ATTR_LADDER] is None:
            _bl = self.get_bill_ladder(account, f"{year}{month:02d}")
            if not _bl:
                # 当月账单未出（如 12 月），退回最近一期已结算账单
                try:
                    _latest = self.api_query_lately_bill_elec(
                        account.area_code, account.ele_customer_id
                    )
                    _ym = str((_latest or {}).get("electricityBillYearMonth") or "")
                    if _ym and _ym != f"{year}{month:02d}":
                        _bl = self.get_bill_ladder(account, _ym)
                except Exception:  # pylint: disable=broad-except
                    _bl = None
            if _bl:
                # 该月无账单（通常为当月）：档位/剩余按【当月累计用电量】判定，
                # 单价取自最近一期账单的阶梯表（与 utility_elf 口径一致）
                _tier = _bl["tier"]; _price = _bl["price"]; _rem = _bl.get("remaining")
                _prices = [r["price"] for r in (_bl.get("rows") or [])]
                try:
                    _day = self.api_query_day_electric_by_m_point(
                        year, month, account.area_code,
                        account.ele_customer_id, account.metering_point_id,
                    )
                    _usage = float(_day.get("totalPower") or 0)
                    _mnum = int(month)
                    _summer = 5 <= _mnum <= 10
                    _t1, _t2 = (260.0, 600.0) if _summer else (200.0, 400.0)
                    _tier = 1 if _usage <= _t1 else (2 if _usage <= _t2 else 3)
                    _cap = _t1 if _tier == 1 else (_t2 if _tier == 2 else None)
                    _rem = round(_cap - _usage, 2) if _cap is not None else None
                    if len(_prices) >= _tier:
                        _price = _prices[_tier - 1]
                    _LOGGER.debug("current tier from usage: %s/%s deg -> tier %s", _usage, f"{year}{month:02d}", _tier)
                except Exception as _e:  # pylint: disable=broad-except
                    _LOGGER.debug("current tier calc failed: %s", _e)
                ladder = {
                    WF_ATTR_LADDER: _tier,
                    WF_ATTR_LADDER_START_DATE: f"{year}-{month:02d}-01",
                    WF_ATTR_LADDER_REMAINING_KWH: _rem,
                    WF_ATTR_LADDER_TARIFF: _price,
                }
                _LOGGER.debug("ladder from bill pdf: %s", _bl["tier"])
        return month_total_cost, month_total_kwh, ladder, by_day


    def get_balance_and_arrears(
        self, account: CSGElectricityAccount
    ) -> tuple[float, float]:
        """Get account balance and arrears"""

        resp_data = self.api_query_account_surplus(
            account.area_code, account.ele_customer_id
        )
        balance = resp_data[0]["balance"]
        arrears = resp_data[0]["arrears"]
        return float(balance), float(arrears)

    def get_year_month_stats(
        self, account: CSGElectricityAccount, year
    ) -> tuple[float, float, list[dict[str, str | float]]]:
        """Get year total kWh, year total charge, kWh/charge by month in current year"""

        resp_data = self.api_get_fee_analyze_details(
            year, account.area_code, account.ele_customer_id
        )

        # ⚠️ 修复（2026-09-04）：南网 api 的 totalBillingElectricity / totalActualAmount 字段
        # "滞后"——只统计到最近一个已结算月(不含当前月/最近月)，导致"今年总用电"偏小(比逐月求和少)。
        # 改用 electricAndChargeList(逐月) 累加 = 真实"今年至今"。若列表为空则回退原字段。
        by_month = []
        for m_data in resp_data["electricAndChargeList"]:
            by_month.append(
                {
                    WF_ATTR_MONTH: m_data[JSON_KEY_YEAR_MONTH],
                    WF_ATTR_CHARGE: float(m_data["actualTotalAmount"]),
                    WF_ATTR_KWH: float(m_data["billingElectricity"]),
                }
            )
        if by_month:
            total_year_charge = sum(m[WF_ATTR_CHARGE] for m in by_month)
            total_year_kwh = sum(m[WF_ATTR_KWH] for m in by_month)
        else:
            total_year_charge = resp_data["totalActualAmount"]
            total_year_kwh = resp_data["totalBillingElectricity"]
        return float(total_year_charge), float(total_year_kwh), by_month

    def get_yesterday_kwh(self, account: CSGElectricityAccount) -> float:
        """Get power consumption(kwh) of yesterday"""
        resp_data = self.api_query_day_electric_by_m_point_yesterday(
            account.area_code, account.ele_customer_id
        )
        if resp_data["power"] is not None:
            return float(resp_data["power"])

    # end high-level api wrappers
