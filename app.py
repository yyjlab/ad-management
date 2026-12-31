# ============================================================
# 员工自助注册系统 - 主程序
# 功能：员工通过任意邮箱验证，自动在Windows AD里创建账号
#       + 忘记密码：发重置链接到邮箱，点链接设置新密码
# 运行环境：Docker容器（gunicorn启动）
# ============================================================

import os
import random
import string
import smtplib
import re
import secrets
import logging
import json
import hashlib
import hmac
import shutil
import subprocess
import sys
import struct
import uuid
from collections import Counter
from contextlib import suppress
from functools import wraps
from html import escape
from ipaddress import ip_address
import threading
import time
import ssl
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None

from flask import Flask, request, jsonify, session, Response, redirect, has_app_context
from flask.sessions import SecureCookieSessionInterface
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import literal, or_, union_all
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import joinedload
from werkzeug.security import check_password_hash, generate_password_hash
import ldap3
import gitlab_accounts as gitlab
import ad_recycle_bin as recycle
import ad_profiles as profiles
import computer_usage as usage
import platform_settings as enterprise
import settings_backup as backups
import system_health as health
import admin_changes as audit
from cryptography.fernet import InvalidToken
from platform_settings import runtime
from sqlalchemy.orm.exc import StaleDataError
from ldap3.core.exceptions import LDAPException
from urllib.parse import urlencode, urlsplit
from dingtalk_auth import DingTalkClient, DingTalkConfig, DingTalkError
from gpo_password_policy import GpoPasswordPolicy, PolicyError, validate_changes as validate_gpo_changes
from gpo_endpoint_policy import GpoEndpointPolicy, validate_policy as validate_endpoint_policy
from ad_precreate import PrecreateDirectory, PrecreateError, account_ids, build_user_attributes, validate_spec
from ad_bulk_delete import (BulkDeleteDirectory, LIMIT as BULK_DELETE_LIMIT, SCAN_PAGE,
                            PRECREATED_DAYS, blocked_reason, unissued_reason, delete_report)
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from account_notifications import (VPN_TEMPLATE_ID, define_models as define_notice_models,
                                   seed_templates as seed_notice_templates, register_notifications)

# ============================================================
# 初始化 Flask 应用
# ============================================================
app = Flask(__name__)
try:
    from config import Config
    app.config.from_object(Config)
    app.config['LEGACY_INSTALL'] = True
except ModuleNotFoundError as exc:
    if exc.name != 'config':
        raise
    app.config.update(LEGACY_INSTALL=False, SQLALCHEMY_DATABASE_URI='sqlite:///platform.db')
os.makedirs(app.instance_path, exist_ok=True)


def ensure_stable_secret_key():
    """
    Gunicorn 多 worker 时必须使用稳定 SECRET_KEY。
    如果配置里用了随机值，每次请求落到不同 worker 会导致后台登录态异常。
    """
    folder = app.root_path if app.config['LEGACY_INSTALL'] else app.instance_path
    secret_file = os.path.join(folder, '.flask_secret_key')
    secret = os.environ.get('FLASK_SECRET_KEY') or os.environ.get('SECRET_KEY')
    if not secret:
        if os.path.exists(secret_file):
            with open(secret_file, 'r', encoding='utf-8') as f:
                secret = f.read().strip()
        else:
            secret = secrets.token_urlsafe(48)
            pending = secret_file + '.' + uuid.uuid4().hex
            try:
                with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
                    f.write(secret)
                os.link(pending, secret_file)
            except FileExistsError:
                with open(secret_file, 'r', encoding='utf-8') as f:
                    secret = f.read().strip()
            finally:
                with suppress(FileNotFoundError):
                    os.unlink(pending)
    if not secret:
        raise RuntimeError('系统密钥为空，请检查持久化目录')
    app.config['SECRET_KEY'] = secret


ensure_stable_secret_key()
app.config.setdefault('SESSION_COOKIE_NAME', 'employee_register_admin_session')


class AdminSessionInterface(SecureCookieSessionInterface):
    def get_expiration_time(self, app, session):
        if session.get('admin_expires'):
            return datetime.fromtimestamp(session['admin_expires'], timezone.utc)
        return super().get_expiration_time(app, session)


# The signed cookie has a fixed verifier ceiling. Each login has its own sliding timeout.
app.permanent_session_lifetime = timedelta(minutes=99999)
app.session_interface = AdminSessionInterface()
db = SQLAlchemy(app)
PlatformSection = enterprise.define_settings(db)
app.extensions['platform_sections'] = PlatformSection
account_notice_models = define_notice_models(db)

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["10 per minute"],
    storage_uri="memory://"
)

# ============================================================
# 日志配置
# 三个独立日志文件，都在 app.py 同目录下：
#   register.log → 注册相关操作
#   reset.log    → 重置密码相关操作
#   admin.log    → 管理员后台操作（禁用/删除账号）
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

log_formatter = logging.Formatter('%(asctime)s | %(levelname)s | %(message)s',
                                   datefmt='%Y-%m-%d %H:%M:%S')

def make_logger(name, filename):
    """创建独立logger，同时写文件和控制台"""
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    fh = logging.FileHandler(os.path.join(BASE_DIR, filename), encoding='utf-8')
    fh.setFormatter(log_formatter)
    ch = logging.StreamHandler()
    ch.setFormatter(log_formatter)
    logger.addHandler(fh)
    logger.addHandler(ch)
    return logger

register_logger = make_logger('register', 'register.log')  # 注册日志
reset_logger    = make_logger('reset',    'reset.log')     # 重置密码日志
admin_logger    = make_logger('admin',    'admin.log')     # 管理员操作日志

LOCAL_TZ = ZoneInfo('Asia/Shanghai') if ZoneInfo else None


# ============================================================
# 数据库模型
# ============================================================

class VerificationCode(db.Model):
    """验证码表：每次发送验证码插一条，过期或用过的都算失败"""
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), nullable=False)
    employee_id = db.Column(db.String(20), nullable=False)
    code = db.Column(db.String(6), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_used = db.Column(db.Boolean, default=False)


class RegisterLog(db.Model):
    """操作日志表：注册、重置密码，成功失败都记录"""
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120))
    employee_id = db.Column(db.String(20))
    status = db.Column(db.String(20))      # success / failed / reset_success / reset_failed
    message = db.Column(db.String(200))
    ip_address = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class AdminLoginLog(db.Model):
    """后台管理员登录日志：成功失败都记录，便于追踪谁在什么时间登录"""
    id = db.Column(db.Integer, primary_key=True)
    admin_username = db.Column(db.String(50))
    success = db.Column(db.Boolean, default=False)
    message = db.Column(db.String(200))
    ip_address = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class AdminActionLog(db.Model):
    """后台高危/管理操作日志：删除、锁定、解锁、改资料、重置密码等"""
    id = db.Column(db.Integer, primary_key=True)
    admin_username = db.Column(db.String(50))
    action = db.Column(db.String(50))
    target_employee_id = db.Column(db.String(20))
    message = db.Column(db.String(300))
    ip_address = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class AdminActionChange(db.Model):
    """Separate table so existing action logs need no column migration."""
    log_id = db.Column(db.Integer, db.ForeignKey('admin_action_log.id', ondelete='CASCADE'), primary_key=True)
    items = db.Column(db.JSON, nullable=False)


class AdProfileImportItem(db.Model):
    id = db.Column(db.String(64), primary_key=True)
    log_id = db.Column(db.Integer, nullable=False)


class AdPurgeClaim(db.Model):
    """One confirmed attempt per object, shared by the web workers and daily job."""
    id = db.Column(db.String(64), primary_key=True)
    revision = db.Column(db.String(64), unique=True)
    log_id = db.Column(db.Integer, nullable=False)


class AdRestoreRecord(db.Model):
    id = db.Column(db.String(64), primary_key=True)
    guid = db.Column(db.String(36), nullable=False)
    kind = db.Column(db.String(12), nullable=False)
    account = db.Column(db.String(256), nullable=False)
    target = db.Column(db.Text, nullable=False)
    operator = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(16), nullable=False, default='pending')
    message = db.Column(db.String(200), nullable=False, default='已提交恢复流程，请核实结果')
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)


class AdminUser(db.Model):
    """后台登录用户：超级管理员、管理员、只读用户。"""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='readonly')
    permissions = db.Column(db.String(500), default='')
    is_active = db.Column(db.Boolean, default=True)
    created_by = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class SystemSetting(db.Model):
    """后台系统设置，只允许超级管理员修改。"""
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(80), unique=True, nullable=False)
    value = db.Column(db.String(500), nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)


class GitLabConnection(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(500), nullable=False)
    token = db.Column(db.Text, nullable=False)
    accounts = db.Column(db.JSON)
    synced_at = db.Column(db.DateTime)
    next_sync = db.Column(db.DateTime)
    lease_until = db.Column(db.DateTime)
    error = db.Column(db.String(500))


class DingTalkAccount(db.Model):
    """钉钉身份与平台账号的独立对应记录，不关联 AD 域账号。"""
    identity_hash = db.Column(db.String(64), primary_key=True)
    admin_user_id = db.Column(db.Integer, db.ForeignKey('admin_user.id'), unique=True, nullable=False)
    admin_user = db.relationship('AdminUser', backref=db.backref(
        'dingtalk_account', uselist=False, cascade='all, delete-orphan'
    ))
    employee_name = db.Column(db.String(80), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class DingTalkLoginState(db.Model):
    """跨 Gunicorn worker 共用的一次性授权状态。"""
    state_hash = db.Column(db.String(64), primary_key=True)
    browser_hash = db.Column(db.String(64), nullable=False)
    client_hash = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)


class EmployeeAccountProvision(db.Model):
    """新员工工号发放及AD账号创建记录。"""
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.String(20), unique=True, nullable=False)
    reservation_token = db.Column(db.String(64), unique=True, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='reserved')
    full_name = db.Column(db.String(80))
    department = db.Column(db.String(80))
    email = db.Column(db.String(120))
    manager_name = db.Column(db.String(80))
    job_title = db.Column(db.String(80))
    note = db.Column(db.String(500))
    message = db.Column(db.String(300))
    created_by = db.Column(db.String(50), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AdPrecreateBatch(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    request_key = db.Column(db.String(36), nullable=False, unique=True)
    spec = db.Column(db.Text, nullable=False)
    password_mac = db.Column(db.String(64), nullable=False)
    created_by = db.Column(db.String(50), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    items = db.relationship('AdPrecreateItem', backref='batch', order_by='AdPrecreateItem.employee_id')


class AdPrecreateItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    batch_id = db.Column(db.String(36), db.ForeignKey('ad_precreate_batch.id'), nullable=False, index=True)
    employee_id = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='pending')
    message = db.Column(db.String(200), nullable=False, default='待创建')
    attempt_token = db.Column(db.String(32))
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)
    object_guid = db.Column(db.String(80))
    __table_args__ = (db.UniqueConstraint('batch_id', 'employee_id', name='uq_precreate_batch_account'),)


class AdBulkDeleteBatch(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    request_key = db.Column(db.String(36), nullable=False, unique=True)
    spec = db.Column(db.Text, nullable=False)
    created_by = db.Column(db.String(50), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    items = db.relationship('AdBulkDeleteItem', backref='batch', order_by='AdBulkDeleteItem.employee_id')


class AdBulkDeleteItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    batch_id = db.Column(db.String(36), db.ForeignKey('ad_bulk_delete_batch.id'), nullable=False, index=True)
    employee_id = db.Column(db.String(20), nullable=False)
    snapshot = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='pending')
    message = db.Column(db.String(200), nullable=False, default='待复查后删除')
    attempt_token = db.Column(db.String(32))
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)
    __table_args__ = (db.UniqueConstraint('batch_id', 'employee_id', name='uq_bulk_delete_account'),)


class AdminSessionAudit(db.Model):
    """后台在线审计：记录最后活跃时间，用于判断谁在线。"""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    role = db.Column(db.String(20))
    ip_address = db.Column(db.String(50))
    login_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_online = db.Column(db.Boolean, default=True)


class PendingApproval(db.Model):
    """危险操作二人审批：删除账号、批量改密等。"""
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(80), nullable=False)
    target = db.Column(db.String(80))
    payload = db.Column(db.Text)
    requested_by = db.Column(db.String(50), nullable=False)
    approved_by = db.Column(db.String(50))
    status = db.Column(db.String(20), default='pending')
    message = db.Column(db.String(300))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    approved_at = db.Column(db.DateTime)
    executed_at = db.Column(db.DateTime)


class PasswordExpireReminderLog(db.Model):
    """密码到期提醒日志，避免同一用户同一提醒日重复发送。"""
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.String(20), nullable=False)
    full_name = db.Column(db.String(80))
    email = db.Column(db.String(120))
    pwd_last_set = db.Column(db.DateTime)
    expire_at = db.Column(db.DateTime)
    remind_days = db.Column(db.Integer)
    success = db.Column(db.Boolean, default=False)
    message = db.Column(db.String(300))
    ip_address = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class HealthReport(db.Model):
    """Only the most recent dashboard report and current worker lease are retained."""
    id = db.Column(db.Integer, primary_key=True)
    run = db.Column(db.String(32))
    lease_until = db.Column(db.DateTime)
    daily_date = db.Column(db.Date)
    checked_at = db.Column(db.DateTime)
    items = db.Column(db.JSON)
    notified = db.Column(db.String(64))
    failed = db.Column(db.Boolean, default=False)


class SchedulerJobLock(db.Model):
    """自动任务锁：多 worker 同时触发时，保证每天只有一个进程真正执行。"""
    id = db.Column(db.Integer, primary_key=True)
    job_name = db.Column(db.String(80), nullable=False)
    run_date = db.Column(db.String(10), nullable=False)
    status = db.Column(db.String(20), default='running')
    message = db.Column(db.String(300))
    locked_at = db.Column(db.DateTime, default=datetime.utcnow)
    finished_at = db.Column(db.DateTime)
    __table_args__ = (db.UniqueConstraint('job_name', 'run_date', name='uq_scheduler_job_date'),)


class PasswordReminderSendLock(db.Model):
    """邮件发送锁：保证同一用户同一提醒节点同一天只发送一次。"""
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.String(20), nullable=False)
    remind_days = db.Column(db.Integer, nullable=False)
    send_date = db.Column(db.String(10), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    __table_args__ = (db.UniqueConstraint('employee_id', 'remind_days', 'send_date', name='uq_password_reminder_send_once'),)


class ComputerUseDay(db.Model):
    """Local calendar days, independent of the lifetime count used for deletion checks."""
    day = db.Column(db.Date, primary_key=True)
    domain = db.Column(db.String(50), primary_key=True)
    computer_name = db.Column(db.String(80), primary_key=True)
    username = db.Column(db.String(50), primary_key=True)
    serial = db.Column(db.String(80), nullable=False, default='')
    other_serial = db.Column(db.String(80), nullable=False, default='')
    last_seen = db.Column(db.DateTime, nullable=False)


class ComputerCheckin(db.Model):
    """客户端登录上报：记录真实用户-计算机最近使用情况。"""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), nullable=False)
    computer_name = db.Column(db.String(80), nullable=False)
    domain = db.Column(db.String(80))
    ip_address = db.Column(db.String(50))
    user_agent = db.Column(db.String(200))
    checkin_count = db.Column(db.Integer, default=0)
    first_checkin_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_checkin_at = db.Column(db.DateTime, default=datetime.utcnow)
    raw_payload = db.Column(db.Text)
    __table_args__ = (db.UniqueConstraint('username', 'computer_name', name='uq_computer_checkin_user_computer'),)


class PasswordResetToken(db.Model):
    """密码重置Token表：忘记密码时生成token发到邮箱，点链接时验证"""
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.String(20), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    token = db.Column(db.String(64), nullable=False, unique=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_used = db.Column(db.Boolean, default=False)


def ensure_database_tables():
    """创建数据库表；gunicorn多worker同时启动时，表已存在就跳过。"""
    try:
        db.create_all()
        seed_notice_templates(db, account_notice_models)
        bootstrap_super_admin()
        enterprise.seed(PlatformSection, db)
        company = app.config.get('COMPANY_NAME') or ('微丰启' if enterprise.defaults(app.config)['UPN_SUFFIX'] == 'wfq.com' else '企业')
        set_default_setting('company_name', company)
        set_default_setting('admin_title', app.config.get('ADMIN_TITLE', 'IT管理后台'))
        set_default_setting('admin_session_minutes', app.config.get('ADMIN_SESSION_MINUTES', 10))
        set_default_setting('super_admin_session_minutes', app.config.get('SUPER_ADMIN_SESSION_MINUTES', 480))
        set_default_setting('allow_delete_user', app.config.get('ALLOW_DELETE_USER', 'true'))
        set_default_setting('security_brand', app.config.get('SECURITY_BRAND', company + '安全提醒'))
        set_default_setting('security_notice', app.config.get('SECURITY_NOTICE', '为了保障公司账号安全，请及时修改密码，避免影响电脑登录和业务系统访问。'))
        set_default_setting('password_expire_days', app.config.get('PASSWORD_EXPIRE_DAYS', 90))
        set_default_setting('password_reminder_days', app.config.get('PASSWORD_REMINDER_DAYS', '15,7,1'))
        set_default_setting('password_reminder_enabled', app.config.get('PASSWORD_REMINDER_ENABLED', 'true'))
        set_default_setting('password_reminder_batch_size', app.config.get('PASSWORD_REMINDER_BATCH_SIZE', 50))
        set_default_setting('password_reminder_auto_time', app.config.get('PASSWORD_REMINDER_AUTO_TIME', '09:00'))
        set_default_setting('password_reminder_auto_token', app.config.get('PASSWORD_REMINDER_AUTO_TOKEN', secrets.token_urlsafe(32)))
        set_default_setting('client_checkin_token', app.config.get('CLIENT_CHECKIN_TOKEN', secrets.token_urlsafe(32)))
        db.session.commit()
    except OperationalError as e:
        db.session.rollback()
        if 'already exists' not in str(e):
            raise
        # Another Gunicorn worker is creating these tables. Do not run a partial migration.
        raise
    except IntegrityError:
        db.session.rollback()


# ============================================================
# 工具函数
# ============================================================

def generate_code(length=6):
    """生成6位随机数字验证码"""
    return ''.join(random.choices(string.digits, k=length))


def generate_token():
    """生成64位安全随机token，用于密码重置链接"""
    return secrets.token_hex(32)


def employee_rule():
    if not has_app_context():
        return dict(prefix='wfq', digits=6)
    config = runtime()
    return dict(prefix=config['EMPLOYEE_PREFIX'], digits=config['EMPLOYEE_DIGITS'])


def is_valid_employee_id(employee_id):
    rule = employee_rule()
    return bool(re.fullmatch(re.escape(rule['prefix']) + r'[0-9]{%d}' % rule['digits'], employee_id or '', re.I))


def employee_filter(extra=''):
    prefix = ldap_escape(employee_rule()['prefix'])
    return f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={prefix}*){extra})'


def upn_suffix():
    return runtime()['UPN_SUFFIX'] or '.'.join(re.findall(r'(?i)(?:^|,)\s*DC=([^,]+)', runtime()['AD_BASE_DN']))


@app.get('/api/employee-rule')
def public_employee_rule():
    return jsonify(employee_rule())


def is_valid_ad_account_name(value):
    """允许查询/维护已有AD账号名；生产注册仍使用严格工号规则。"""
    return bool(re.fullmatch(r'[A-Za-z0-9._-]{1,64}', value or ''))


def is_valid_email(email):
    """
    校验邮箱格式，任意邮箱都可以（QQ、163、企业邮均可）
    只检查格式，不限制域名
    """
    return bool(re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email))


def valid_profile_text(value):
    return bool(re.fullmatch(r"[\w .·'()（）/-]{1,50}", value or ''))


def validate_password(password):
    """
    校验密码强度，返回 (是否通过, 错误信息)
    平台要求：至少8位，包含大小写字母和数字，特殊符号可选
    """
    if len(password) < 8:
        return False, '密码至少8位'
    if not re.search(r'[A-Z]', password):
        return False, '密码需包含大写字母'
    if not re.search(r'[a-z]', password):
        return False, '密码需包含小写字母'
    if not re.search(r'\d', password):
        return False, '密码需包含数字'
    return True, ''


ROLE_PERMISSIONS = {
    'super_admin': [
        'view_user', 'edit_user', 'reset_password', 'lock_user', 'unlock_user', 'disable_user',
        'delete_user', 'view_logs', 'manage_admins', 'system_settings',
        'password_policy', 'view_dashboard', 'view_computers'
    ],
    'admin': [
    'view_user', 'edit_user', 'reset_password', 'lock_user', 'unlock_user', 'disable_user',
        'view_logs', 'view_dashboard', 'view_computers'
    ],
    'readonly': ['view_user', 'view_dashboard']
}


def split_permissions(value):
    if not value:
        return []
    return [p.strip() for p in value.split(',') if p.strip()]


def permissions_for_role(role):
    return ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS['readonly'])


def sanitized_permissions(role, permissions):
    allowed = set(permissions_for_role(role))
    if role == 'admin':
        allowed.add('delete_user')
    cleaned = [p for p in (permissions or []) if p in allowed]
    if role != 'super_admin':
        cleaned = [p for p in cleaned if p != 'password_policy']
    if role == 'readonly':
        cleaned = [p for p in cleaned if p not in ('delete_user', 'edit_user', 'reset_password', 'lock_user', 'unlock_user', 'disable_user', 'view_logs')]
    return cleaned


def user_permissions(user):
    if not user:
        return []
    if user.role == 'super_admin':
        return ROLE_PERMISSIONS['super_admin']
    custom = split_permissions(user.permissions)
    if user.role == 'admin':
        permissions = list(ROLE_PERMISSIONS['admin'])
        if 'delete_user' in custom:
            permissions.append('delete_user')
        return sanitized_permissions(user.role, permissions)
    return sanitized_permissions(user.role, permissions_for_role(user.role))


def config_super_admin_username():
    return app.config.get('SUPER_ADMIN_USERNAME') or app.config.get('ADMIN_USERNAME')


def ensure_current_super_admin(user):
    if user and user.username == config_super_admin_username() and user.role != 'super_admin':
        user.role = 'super_admin'
        user.permissions = ','.join(ROLE_PERMISSIONS['super_admin'])
        user.is_active = True
        db.session.commit()
    return user


def bootstrap_super_admin():
    """从config.py初始化超级管理员；子账户之后都在用户中心维护。"""
    username = config_super_admin_username()
    password = app.config.get('SUPER_ADMIN_PASSWORD') or app.config.get('ADMIN_PASSWORD')
    if not username or not password:
        return

    with db.session.no_autoflush:
        existing = AdminUser.query.filter_by(username=username).first()
    if existing:
        if existing.role != 'super_admin':
            existing.role = 'super_admin'
            existing.permissions = ','.join(ROLE_PERMISSIONS['super_admin'])
            db.session.commit()
        return

    try:
        db.session.add(AdminUser(
            username=username,
            password_hash=generate_password_hash(password),
            role='super_admin',
            permissions=','.join(ROLE_PERMISSIONS['super_admin']),
            created_by='config'
        ))
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = AdminUser.query.filter_by(username=username).first()
        if existing and existing.role != 'super_admin':
            existing.role = 'super_admin'
            existing.permissions = ','.join(ROLE_PERMISSIONS['super_admin'])
            db.session.commit()


def get_setting(key, default):
    setting = SystemSetting.query.filter_by(key=key).first()
    return setting.value if setting else default


def set_setting(key, value):
    setting = SystemSetting.query.filter_by(key=key).first()
    if not setting:
        setting = SystemSetting(key=key, value=str(value))
        db.session.add(setting)
    else:
        setting.value = str(value)
        setting.updated_at = datetime.utcnow()


def set_default_setting(key, value):
    with db.session.no_autoflush:
        exists = SystemSetting.query.filter_by(key=key).first()
    if not exists:
        db.session.add(SystemSetting(key=key, value=str(value)))


def get_or_create_setting(key, default_factory):
    setting = SystemSetting.query.filter_by(key=key).first()
    if setting:
        return setting.value
    value = default_factory() if callable(default_factory) else default_factory
    setting = SystemSetting(key=key, value=str(value))
    db.session.add(setting)
    db.session.commit()
    return setting.value


def checkin_settings():
    raw = get_setting('computer_usage', '')
    return usage.validate(json.loads(raw)) if raw else usage.defaults(runtime().get('AD_BASE_DN', ''))


def checkin_key(config):
    secret = get_or_create_setting('client_checkin_token', lambda: secrets.token_urlsafe(32))
    return usage.report_key(secret or app.secret_key, config)


@app.route('/api/client/computer_checkin', methods=['POST'])
@limiter.limit("120 per minute")
def client_computer_checkin():
    """Record a login observation, not a verified assignment."""
    config = checkin_settings()
    if not config['enabled']:
        return jsonify(success=False, message='登录上报未启用'), 403
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify(success=False, message='上报数据无效'), 400
    token = request.headers.get('X-Checkin-Token') or str(data.get('token') or '')
    legacy = app.config.get('CLIENT_CHECKIN_TOKEN')
    legacy_client = config['scope'] == 'domain' and legacy and hmac.compare_digest(token.encode(), legacy.encode())
    if not legacy_client and not hmac.compare_digest(token.encode(), checkin_key(config).encode()):
        return jsonify(success=False, message='请使用最新的上报脚本'), 403
    username = str(data.get('username') or '').strip().lower()
    computer_name = str(data.get('computer') or data.get('computer_name') or '').strip().upper()
    domain = str(data.get('domain') or '').strip().upper()
    if not usage.ACCOUNT.fullmatch(username) or not usage.COMPUTER.fullmatch(computer_name):
        return jsonify(success=False, message='账号或计算机名格式不正确'), 400
    if (domain != config['domain'] or domain == computer_name or
            (config['scope'] == 'test' and (username != config['username'] or computer_name != config['computer']))):
        return jsonify(success=False, message='不在上报范围内'), 403
    serial = usage.serial_text(data.get('serial'))
    now = local_now()
    raw_payload = json.dumps({'serial': serial}, ensure_ascii=False)

    def upsert_checkin():
        daily = db.session.get(ComputerUseDay, (now.date(), domain, computer_name, username))
        if not daily:
            daily = ComputerUseDay(day=now.date(), domain=domain, computer_name=computer_name,
                                   username=username, serial=serial)
            db.session.add(daily)
        daily.last_seen = max(daily.last_seen or now, now)
        if serial and daily.serial and daily.serial.upper() != serial.upper():
            daily.other_serial = daily.serial
        if serial:
            daily.serial = serial
        ComputerUseDay.query.filter(ComputerUseDay.day < now.date() - timedelta(days=89)).delete(
            synchronize_session=False)
        row = ComputerCheckin.query.filter_by(username=username, computer_name=computer_name).first()
        if not row:
            row = ComputerCheckin(
                username=username,
                computer_name=computer_name,
                domain=domain,
                ip_address=request.remote_addr,
                user_agent=request.user_agent.string[:200],
                checkin_count=1,
                first_checkin_at=now,
                last_checkin_at=now,
                raw_payload=raw_payload
            )
            db.session.add(row)
            return
        row.domain = domain
        row.ip_address = request.remote_addr
        row.user_agent = request.user_agent.string[:200]
        row.checkin_count = (row.checkin_count or 0) + 1
        row.last_checkin_at = now
        row.raw_payload = raw_payload

    try:
        upsert_checkin()
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        upsert_checkin()
        db.session.commit()

    return jsonify({'success': True, 'message': '上报成功'})


def current_admin_user():
    username = session.get('admin_username')
    if not username:
        return None
    return ensure_current_super_admin(AdminUser.query.filter_by(username=username, is_active=True).first())


def has_permission(permission):
    user = current_admin_user()
    return bool(user and permission in user_permissions(user))


def is_super_admin_user(user=None):
    user = user or current_admin_user()
    return bool(user and user.role == 'super_admin')


def permission_required(permission):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get('admin_logged_in'):
                return jsonify({'success': False, 'message': '未登录，请重新登录'})
            touch_admin_session()
            if not has_permission(permission):
                return jsonify({'success': False, 'message': '权限不足'})
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def verify_admin_credentials(username, password):
    """保留给旧流程兼容；现在主要用于登录。"""
    user = ensure_current_super_admin(AdminUser.query.filter_by(username=username, is_active=True).first())
    return bool(user and check_password_hash(user.password_hash, password))


def admin_required(fn):
    """后台API统一登录校验。"""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return jsonify({'success': False, 'message': '未登录，请重新登录'})
        touch_admin_session()
        return fn(*args, **kwargs)
    return wrapper


def current_admin_username():
    return session.get('admin_username', 'unknown')


def touch_admin_session():
    username = session.get('admin_username')
    if not username:
        return
    audit = AdminSessionAudit.query.filter_by(username=username).first()
    now = datetime.utcnow()
    if not audit:
        audit = AdminSessionAudit(username=username, role=session.get('admin_role'), ip_address=request.remote_addr)
        db.session.add(audit)
    audit.role = session.get('admin_role')
    audit.ip_address = request.remote_addr
    audit.last_seen_at = now
    audit.is_online = True
    db.session.commit()


def logout_admin_session(username):
    audit = AdminSessionAudit.query.filter_by(username=username).first()
    if audit:
        audit.is_online = False
        audit.last_seen_at = datetime.utcnow()
        db.session.commit()


def mark_admin_login_session(username, role, ip_address):
    now = datetime.utcnow()
    audit = AdminSessionAudit.query.filter_by(username=username).first()
    if not audit:
        audit = AdminSessionAudit(username=username)
        db.session.add(audit)
    audit.role = role
    audit.ip_address = ip_address
    audit.login_at = now
    audit.last_seen_at = now
    audit.is_online = True
    db.session.commit()


def admin_session_tag(user):
    identity = json.dumps([user.id, user.username, user.role, user.password_hash])
    return hmac.new(app.secret_key.encode(), ('admin-session:' + identity).encode(), hashlib.sha256).hexdigest()


def refresh_admin_expiry(role):
    minutes = int(get_setting('super_admin_session_minutes' if role == 'super_admin' else 'admin_session_minutes',
                              480 if role == 'super_admin' else 10))
    session['admin_expires'] = time.time() + minutes * 60


@app.before_request
def check_admin_expiry():
    if not session.permanent or not session.get('admin_logged_in'):
        return
    if session.get('admin_expires', 0) <= time.time():
        session.clear()
        return
    user = current_admin_user()
    if not user or not secrets.compare_digest(session.get('admin_tag', ''), admin_session_tag(user)):
        session.clear()
        return
    refresh_admin_expiry(user.role)


def enterprise_csrf_token():
    if 'enterprise_csrf' not in session:
        session['enterprise_csrf'] = secrets.token_urlsafe(32)
    return session['enterprise_csrf']


def start_admin_login_session(user, message='登录成功'):
    session.clear()
    session['admin_logged_in'] = True
    session['admin_username'] = user.username
    session['admin_role'] = user.role
    session.permanent = True
    session['admin_tag'] = admin_session_tag(user)
    # Both settings GETs refresh the session cookie, so seed the token before they race.
    if is_super_admin_user(user):
        enterprise_csrf_token()
    refresh_admin_expiry(user.role)
    db.session.add(AdminLoginLog(
        admin_username=user.username, success=True, message=message, ip_address=request.remote_addr
    ))
    db.session.commit()
    mark_admin_login_session(user.username, user.role, request.remote_addr)
    admin_logger.info(f'{message} | 用户名:{user.username} | IP:{request.remote_addr}')


def write_admin_action(action, target_employee_id, message, ip_address, admin_username=None, *, changes=None):
    """写管理员操作日志到数据库和 admin.log 文件。"""
    operator = admin_username or current_admin_username()
    log = AdminActionLog(
        admin_username=operator,
        action=action,
        target_employee_id=target_employee_id,
        message=message,
        ip_address=ip_address
    )
    db.session.add(log)
    if changes:
        db.session.flush()
        db.session.add(AdminActionChange(log_id=log.id, items=changes))
    db.session.commit()
    admin_logger.warning(
        f"{action} | 操作人:{operator} | 目标:{target_employee_id} | {message} | IP:{ip_address}"
    )


def create_pending_approval(action, target, payload, message):
    approval = PendingApproval(
        action=action,
        target=target,
        payload=json.dumps(payload, ensure_ascii=False),
        requested_by=current_admin_username(),
        message=message
    )
    db.session.add(approval)
    db.session.commit()
    return approval


def validate_approval(approval_id, operation, target, **fields):
    if type(approval_id) is not int or not 0 < approval_id < 2**63:
        return None, '审批编号无效'
    approval = db.session.get(PendingApproval, approval_id)
    if not approval:
        return None, '审批记录不存在'
    if approval.action != operation:
        return None, '审批动作不匹配'
    if approval.status != 'approved':
        return None, '该操作还未完成二人审批'
    if not approval.approved_by or approval.approved_by == current_admin_username():
        return None, '批准人不能执行自己批准的操作'
    if approval.requested_by != current_admin_username():
        return None, '仅发起人可执行已批准的操作'
    payload = parse_json_object(approval.payload)
    if approval.target != target or any(payload.get(k) != v for k, v in fields.items()):
        return None, '执行内容与审批不一致'
    return approval, ''


def claim_approval(approval):
    if approval is None:
        return True
    claimed = PendingApproval.query.filter_by(id=approval.id, status='approved').update(
        {'status': 'executing'}, synchronize_session=False)
    if not claimed:
        db.session.rollback()
        return False
    write_admin_action('执行已批准操作', approval.target, f'审批ID:{approval.id} | 动作:{approval.action}',
                       request.remote_addr)
    return True


def require_yes(data):
    return (data.get('confirm_text') or '').strip().upper() == 'YES'


def parse_json_object(value):
    try:
        parsed = json.loads(value or '{}')
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def utc_now():
    return datetime.utcnow()


def local_now():
    if LOCAL_TZ:
        return datetime.now(LOCAL_TZ).replace(tzinfo=None)
    return datetime.utcnow() + timedelta(hours=8)


def utc_to_local(dt):
    if not dt:
        return None
    if LOCAL_TZ:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=ZoneInfo('UTC'))
        return dt.astimezone(LOCAL_TZ).replace(tzinfo=None)
    if dt.tzinfo is not None:
        dt = dt.replace(tzinfo=None)
    return dt + timedelta(hours=8)


def fmt_local_dt(dt):
    local_dt = utc_to_local(dt)
    return local_dt.strftime('%Y-%m-%d %H:%M:%S') if local_dt else ''


def local_day_start_utc(day):
    if LOCAL_TZ:
        local_start = datetime(day.year, day.month, day.day, tzinfo=LOCAL_TZ)
        return local_start.astimezone(ZoneInfo('UTC')).replace(tzinfo=None)
    return datetime.combine(day, datetime.min.time()) - timedelta(hours=8)


def ad_filetime_to_str(value):
    """把AD的Windows FILETIME转换成中国深圳时间。"""
    if not value:
        return None
    raw = str(value)
    if raw in ('0', 'None') or raw.startswith('1601-01-01'):
        return None
    try:
        filetime = int(raw)
        if filetime <= 0:
            return None
        dt = datetime(1601, 1, 1) + timedelta(microseconds=filetime / 10)
        if dt.year <= 1601:
            return None
        return fmt_local_dt(dt)
    except Exception:
        try:
            dt = value.value.replace(tzinfo=None)
            if dt.year <= 1601:
                return None
            return fmt_local_dt(dt)
        except Exception:
            return raw


def ad_filetime_to_datetime(value):
    """把AD时间转为中国深圳时间的datetime，统计今天登录人数时使用。"""
    if not value:
        return None
    try:
        raw = str(value)
        filetime = int(raw)
        if filetime <= 0:
            return None
        dt = datetime(1601, 1, 1) + timedelta(microseconds=filetime / 10)
        if dt.year <= 1601:
            return None
        return utc_to_local(dt)
    except Exception:
        try:
            dt = value.value.replace(tzinfo=None)
            if dt.year <= 1601:
                return None
            return utc_to_local(dt)
        except Exception:
            return None


def ad_datetime_to_str(value):
    """把AD普通datetime属性转换成中国深圳时间字符串。"""
    if not value:
        return None
    try:
        dt = value.value
        if isinstance(dt, datetime):
            if dt.year <= 1601:
                return None
            if dt.tzinfo is not None:
                return dt.astimezone(LOCAL_TZ).replace(tzinfo=None).strftime('%Y-%m-%d %H:%M:%S') if LOCAL_TZ else dt.replace(tzinfo=None).strftime('%Y-%m-%d %H:%M:%S')
            return fmt_local_dt(dt)
    except Exception:
        pass
    text = str(value)
    return None if text.lower() in ('none', '') else text


def latest_ad_logon_datetime(entry):
    candidates = [
        ad_filetime_to_datetime(getattr(entry, 'lastLogon', None)),
        ad_filetime_to_datetime(getattr(entry, 'lastLogonTimestamp', None))
    ]
    candidates = [dt for dt in candidates if dt]
    return max(candidates) if candidates else None


def login_status_from_ad(entry):
    """AD lastLogonTimestamp 可能为空；logonCount 大于 0 时也视为曾登录。"""
    login_count = int(get_entry_text(entry, 'logonCount', '0') or 0)
    last_logon_dt = latest_ad_logon_datetime(entry)
    has_logged = bool(last_logon_dt or login_count > 0)
    last_logon = last_logon_dt.strftime('%Y-%m-%d %H:%M:%S') if last_logon_dt else ('有登录记录但AD未记录时间' if login_count > 0 else '从未登录')
    return has_logged, login_count, last_logon_dt, last_logon


def latest_action_for_target(target, actions):
    return AdminActionLog.query.filter(
        AdminActionLog.target_employee_id == target,
        AdminActionLog.action.in_(actions)
    ).order_by(AdminActionLog.created_at.desc()).first()


def datetime_to_ad_filetime(dt):
    """把datetime转换为AD Windows FILETIME。"""
    return int((dt - datetime(1601, 1, 1)).total_seconds() * 10000000)


def get_domain_password_max_age_days(conn):
    """读取AD默认域密码最大有效期。maxPwdAge是负数100纳秒间隔。"""
    bases = [runtime().get('AD_BASE_DN')]
    try:
        conn.search(
            search_base='',
            search_filter='(objectClass=*)',
            search_scope=ldap3.BASE,
            attributes=['defaultNamingContext']
        )
        root_base = get_entry_text(conn.entries[0], 'defaultNamingContext') if conn.entries else ''
        if root_base and root_base not in bases:
            bases.insert(0, root_base)
    except Exception:
        pass
    for base in [b for b in bases if b]:
        try:
            conn.search(
                search_base=base,
                search_filter='(objectClass=domainDNS)',
                search_scope=ldap3.BASE,
                attributes=['maxPwdAge']
            )
            if not conn.entries:
                continue
            raw = get_entry_text(conn.entries[0], 'maxPwdAge')
            if not raw:
                continue
            intervals = abs(int(raw))
            if intervals <= 0:
                continue
            return max(1, int(round(intervals / 10_000_000 / 86400)))
        except Exception:
            continue
    return None


def get_user_password_expiry_datetime(entry, max_age_days=None):
    """优先使用AD计算字段，兜底用pwdLastSet + 域密码有效期。"""
    computed = ad_filetime_to_datetime(get_entry_value(entry, 'msDS-UserPasswordExpiryTimeComputed'))
    if computed:
        return computed
    pwd_dt = ad_filetime_to_datetime(get_entry_value(entry, 'pwdLastSet'))
    if pwd_dt and max_age_days:
        return pwd_dt + timedelta(days=max_age_days)
    return None


def infer_password_max_age_days_from_users(conn, sample_size=30):
    """从用户计算到期时间反推密码有效期，用于域策略字段读不到时展示。"""
    try:
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=employee_filter('(pwdLastSet>=1)'),
            search_scope=ldap3.SUBTREE,
            attributes=['pwdLastSet', 'msDS-UserPasswordExpiryTimeComputed', 'userAccountControl'],
            size_limit=sample_size
        )
        candidates = []
        for entry in conn.entries:
            uac = int(get_entry_text(entry, 'userAccountControl', '512') or 512)
            if bool(uac & 65536):
                continue
            pwd_dt = ad_filetime_to_datetime(get_entry_value(entry, 'pwdLastSet'))
            expire_dt = ad_filetime_to_datetime(get_entry_value(entry, 'msDS-UserPasswordExpiryTimeComputed'))
            if not pwd_dt or not expire_dt:
                continue
            days = round((expire_dt - pwd_dt).total_seconds() / 86400)
            if 1 <= days <= 999:
                candidates.append(days)
        if not candidates:
            return None
        return Counter(candidates).most_common(1)[0][0]
    except Exception as e:
        app.logger.warning(f"反推AD密码有效期失败: {e}")
        return None


def get_effective_password_max_age_days(conn):
    """读取或反推AD密码有效期天数，仅用于展示和兜底计算。"""
    return get_domain_password_max_age_days(conn) or infer_password_max_age_days_from_users(conn)


def can_change_password_from_net_user(employee_id):
    """Use Windows net user output when available; it reflects AD change-password ACL."""
    if not employee_id or not shutil.which('net'):
        return None
    try:
        result = subprocess.run(
            ['net', 'user', employee_id, '/domain'],
            capture_output=True,
            text=True,
            timeout=8,
            errors='ignore'
        )
        output = (result.stdout or '') + (result.stderr or '')
        for line in output.splitlines():
            compact = re.sub(r'\s+', '', line).lower()
            if '用户可以更改密码' in compact or 'usermaychangepassword' in compact:
                if compact.endswith('no') or compact.endswith('否'):
                    return False
                if compact.endswith('yes') or compact.endswith('是'):
                    return True
        return None
    except Exception:
        return None


CHANGE_PASSWORD_GUID = uuid.UUID('ab721a53-1e2f-11d0-9819-00aa0040529b')
AD_SD_FLAGS_DACL_ONLY = b'\x30\x03\x02\x01\x04'
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100


def sid_from_bytes(data, offset):
    """Parse a binary SID from a security descriptor."""
    if offset + 8 > len(data):
        return None, offset
    revision = data[offset]
    sub_count = data[offset + 1]
    authority = int.from_bytes(data[offset + 2:offset + 8], 'big')
    pos = offset + 8
    parts = []
    for _ in range(sub_count):
        if pos + 4 > len(data):
            return None, offset
        parts.append(str(struct.unpack_from('<I', data, pos)[0]))
        pos += 4
    return f"S-{revision}-{authority}" + (('-' + '-'.join(parts)) if parts else ''), pos


def object_guid_from_ace(data, offset):
    if offset + 16 > len(data):
        return None
    return uuid.UUID(bytes_le=data[offset:offset + 16])


def can_change_password_from_sd(sd_value):
    """Return False when AD DACL explicitly denies the Change Password right."""
    if not sd_value:
        return None
    data = bytes(sd_value)
    if len(data) < 20:
        return None
    dacl_offset = struct.unpack_from('<I', data, 16)[0]
    if not dacl_offset or dacl_offset + 8 > len(data):
        return None
    ace_count = struct.unpack_from('<H', data, dacl_offset + 4)[0]
    pos = dacl_offset + 8
    denied_change_password = set()
    for _ in range(ace_count):
        if pos + 4 > len(data):
            break
        ace_type = data[pos]
        ace_size = struct.unpack_from('<H', data, pos + 2)[0]
        ace_end = pos + ace_size
        if ace_size < 8 or ace_end > len(data):
            break
        access_mask = struct.unpack_from('<I', data, pos + 4)[0]
        sid_offset = pos + 8
        object_type = None
        if ace_type in (0x05, 0x06):  # ACCESS_ALLOWED_OBJECT_ACE / ACCESS_DENIED_OBJECT_ACE
            if pos + 12 > ace_end:
                pos = ace_end
                continue
            object_flags = struct.unpack_from('<I', data, pos + 8)[0]
            sid_offset = pos + 12
            if object_flags & 0x1:
                object_type = object_guid_from_ace(data, sid_offset)
                sid_offset += 16
            if object_flags & 0x2:
                sid_offset += 16
        sid, _ = sid_from_bytes(data, sid_offset)
        is_change_password_ace = (
            (access_mask & ADS_RIGHT_DS_CONTROL_ACCESS)
            and (object_type is None or object_type == CHANGE_PASSWORD_GUID)
            and sid in ('S-1-1-0', 'S-1-5-10')
        )
        if ace_type in (0x01, 0x06) and is_change_password_ace:
            denied_change_password.add(sid)
        pos = ace_end
    if {'S-1-1-0', 'S-1-5-10'}.issubset(denied_change_password):
        return False
    return True


def can_change_password_from_ad_acl(conn, user_dn):
    """Read AD DACL for the user object. 'User cannot change password' lives in ACL."""
    if not user_dn:
        return None
    try:
        conn.search(
            search_base=user_dn,
            search_filter='(objectClass=*)',
            search_scope=ldap3.BASE,
            attributes=['nTSecurityDescriptor'],
            controls=[('1.2.840.113556.1.4.801', True, AD_SD_FLAGS_DACL_ONLY)]
        )
        if not conn.entries:
            return None
        raw_values = conn.entries[0].entry_raw_attributes.get('nTSecurityDescriptor') or []
        if not raw_values:
            return None
        return can_change_password_from_sd(raw_values[0])
    except Exception as e:
        app.logger.warning(f"读取AD改密权限失败: {e}")
        return None


def is_ad_lockout_value(value):
    """判断AD lockoutTime是否表示当前锁定。"""
    if not value:
        return False
    raw = str(value)
    if raw in ('0', '1601-01-01 00:00:00+00:00', '1601-01-01 00:00:00', 'None'):
        return False
    try:
        return int(raw) > 0
    except Exception:
        return True


def get_entry_value(entry, attr):
    """安全读取ldap3 entry属性，兼容带横杠的AD属性名。"""
    try:
        value = entry[attr]
        if value:
            return value
    except Exception:
        pass
    return getattr(entry, attr, None)


def get_entry_text(entry, attr, default=''):
    """安全读取ldap3 entry属性，避免空字段显示成异常对象。"""
    value = get_entry_value(entry, attr)
    if not value:
        return default
    text = str(value)
    if text.lower() == 'none':
        return default
    return text


def ldap_escape(value):
    return ldap3.utils.conv.escape_filter_chars(value)


DEFAULT_COMPUTER_RULE = dict(mode='number', prefix='WFQ', digits=6, ignore_case=True,
                             letters=True, hyphen=True)


def validate_computer_rule(value):
    if not isinstance(value, dict) or value.get('mode') not in ('number', 'exact'):
        raise ValueError('请选择计算机匹配方式')
    prefix = value.get('prefix')
    if not isinstance(prefix, str) or not re.fullmatch(r'[A-Za-z0-9._-]{0,32}', prefix):
        raise ValueError('前缀最多 32 位，可用字母、数字、点、下划线和横杠')
    if type(value.get('digits')) is not int or not 1 <= value['digits'] <= 20:
        raise ValueError('工号数字位数应为 1 至 20')
    if any(type(value.get(k)) is not bool for k in ('letters', 'hyphen', 'ignore_case')):
        raise ValueError('匹配选项无效')
    return {key: value[key] for key in DEFAULT_COMPUTER_RULE}


def computer_rule():
    if has_app_context():
        raw = get_setting('computer_match_rule', '')
        if raw:
            return validate_computer_rule(json.loads(raw))
        rule = employee_rule()
        return dict(DEFAULT_COMPUTER_RULE, prefix=rule['prefix'].upper(), digits=rule['digits'])
    return DEFAULT_COMPUTER_RULE


def computer_search_base():
    config = runtime() if has_app_context() else app.config
    return config.get('AD_COMPUTER_OU') or config['AD_BASE_DN']


def computer_matches_employee(computer_name, employee_id, rule=None):
    rule = rule or DEFAULT_COMPUTER_RULE
    if rule == DEFAULT_COMPUTER_RULE and not is_valid_employee_id(employee_id.lower()):
        # 保留旧版按非标准账号反查计算机的行为。
        return bool(re.fullmatch(re.escape(employee_id) + r'[A-Za-z]*', computer_name or '', re.I))
    key = employee_id.lower() if rule['ignore_case'] else employee_id
    return bool(key and computer_name_to_employee_id(computer_name, rule) == key)


def computer_name_to_employee_id(computer_name, rule=None):
    rule = rule or DEFAULT_COMPUTER_RULE
    if not is_valid_ad_account_name(computer_name):
        return ''
    account = computer_name
    if rule['mode'] == 'number':
        suffixes = ['']
        if rule['letters']:
            suffixes.append('[A-Za-z]+')
        if rule['hyphen']:
            suffixes.append('(?:-[A-Za-z0-9]+)+')
        pattern = r'(%s[0-9]{%d})(?:%s)' % (re.escape(rule['prefix']), rule['digits'], '|'.join(suffixes))
        match = re.fullmatch(pattern, computer_name, re.I if rule['ignore_case'] else 0)
        if not match:
            return ''
        account = match[1]
    return account.lower() if rule['ignore_case'] else account


def directory_users(conn, account=''):
    pattern = ldap_escape(account) if account else '*'
    entries = conn.extend.standard.paged_search(
        search_base=runtime()['AD_BASE_DN'],
        search_filter=f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={pattern}))',
        attributes=['sAMAccountName', 'description'], paged_size=500, generator=False)
    if conn.result.get('result') != 0:
        raise RuntimeError('AD 账号查询失败')
    for entry in entries:
        if entry['type'] != 'searchResEntry':
            continue
        attrs = entry['attributes']
        account_name = attrs.get('sAMAccountName')
        description = attrs.get('description')
        if isinstance(account_name, list):
            account_name = next(iter(account_name), '')
        if isinstance(description, list):
            description = next(iter(description), '')
        if account_name:
            yield account_name, description or '未填写', entry['dn']


def computer_user_names(conn, rule, account=''):
    return {(sam.lower() if rule['ignore_case'] else sam): name
            for sam, name, _ in directory_users(conn, account)}


def is_infra_computer(name, operating_system, dn):
    text_name = name or ''
    text_os = operating_system or ''
    text_dn = dn or ''
    return (
        text_name.upper().startswith('DC')
        or 'WINDOWS SERVER' in text_os.upper()
        or 'OU=DOMAIN CONTROLLERS' in text_dn.upper()
        or 'CN=DOMAIN CONTROLLERS' in text_dn.upper()
    )


def build_computer_row(entry, user_names, rule):
    """Build one AD computer row for management views."""
    uac = int(get_entry_text(entry, 'userAccountControl', '0') or 0)
    has_logged, login_count, last_logon_dt, last_logon = login_status_from_ad(entry)
    name = get_entry_text(entry, 'cn')
    operating_system = get_entry_text(entry, 'operatingSystem')
    dn = get_entry_text(entry, 'distinguishedName')
    today = local_now().date()
    inactive_days = (today - last_logon_dt.date()).days if last_logon_dt else None
    matched_employee_id = computer_name_to_employee_id(name, rule)
    has_matching_user = matched_employee_id in user_names
    is_disabled = bool(uac & 2)
    is_infra = is_infra_computer(name, operating_system, dn)
    inactive_limit = int(get_setting('computer_inactive_days', '7') or 7)
    review_reasons = []
    if not has_logged:
        review_reasons.append('无登录记录')
    elif inactive_days is not None and inactive_days >= inactive_limit:
        review_reasons.append(f'{inactive_limit}天未登录')
    if not has_matching_user:
        review_reasons.append('无对应用户')
    if is_infra:
        review_reasons = ['域控/服务器，不进入清理参考']
    action = latest_action_for_target(name, ['删除计算机', '删除计算机完成', '禁用计算机', '启用计算机'])
    return {
        'name': name,
        'dns_host_name': get_entry_text(entry, 'dNSHostName'),
        'description': get_entry_text(entry, 'description'),
        'operating_system': operating_system,
        'status': '已禁用' if is_disabled else '正常',
        'login_status': '已登录' if has_logged else '未登录',
        'login_count': login_count,
        'last_logon': last_logon,
        'inactive_days': inactive_days,
        'inactive_label': f'{inactive_days}天' if inactive_days is not None else '无登录记录',
        'matched_employee_id': matched_employee_id,
        'matched_name': user_names.get(matched_employee_id, ''),
        'matching_user_status': matched_employee_id if has_matching_user else ('域控服务器' if is_infra else '无对应用户'),
        'has_matching_user': has_matching_user,
        'is_infra': is_infra,
        'review_reason': '、'.join(review_reasons) if review_reasons else '正常',
        'password_last_set': ad_filetime_to_str(getattr(entry, 'pwdLastSet', None)) or '',
        'when_created': ad_datetime_to_str(getattr(entry, 'whenCreated', None)) or get_entry_text(entry, 'whenCreated'),
        'when_changed': ad_datetime_to_str(getattr(entry, 'whenChanged', None)) or get_entry_text(entry, 'whenChanged'),
        'dn': dn,
        'operator': action.admin_username if action else '',
        'action': action.action if action else '',
        'reason': action.message if action else ('AD userAccountControl 显示禁用' if is_disabled else ''),
        'action_time': fmt_local_dt(action.created_at) if action else ''
    }


def get_related_computers(conn, employee_id):
    """按工号找关联计算机：WFQ101111、WFQ101111A、WFQ101111-MACMINI 等。"""
    rule = computer_rule()
    prefix = employee_id
    conn.search(
        search_base=computer_search_base(),
        search_filter=f'(&(objectCategory=computer)(cn={ldap_escape(prefix)}*))',
        search_scope=ldap3.SUBTREE,
        attributes=[
            'cn', 'dNSHostName', 'distinguishedName', 'description',
            'operatingSystem', 'userAccountControl', 'logonCount',
            'lastLogon', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated', 'whenChanged'
        ]
    )
    computers = []
    for entry in conn.entries:
        name = get_entry_text(entry, 'cn')
        if not computer_matches_employee(name, employee_id, rule):
            continue
        uac = int(get_entry_text(entry, 'userAccountControl', '0') or 0)
        has_logged, login_count, last_logon_dt, last_logon = login_status_from_ad(entry)
        computers.append({
            'name': name,
            'dns_host_name': get_entry_text(entry, 'dNSHostName'),
            'description': get_entry_text(entry, 'description'),
            'operating_system': get_entry_text(entry, 'operatingSystem'),
            'status': '已禁用' if bool(uac & 2) else '正常',
            'login_status': '已登录' if has_logged else '未登录',
            'login_count': login_count,
            'last_logon': last_logon,
            'password_last_set': ad_filetime_to_str(getattr(entry, 'pwdLastSet', None)) or '未知',
            'when_created': get_entry_text(entry, 'whenCreated'),
            'when_changed': get_entry_text(entry, 'whenChanged'),
            'dn': get_entry_text(entry, 'distinguishedName')
        })
    return computers


with app.app_context():
    for attempt in range(8):
        try:
            ensure_database_tables()
            if PlatformSection.query.count() >= len(enterprise.SECTIONS):
                break
        except OperationalError as exc:
            if 'already exists' not in str(exc):
                raise
        time.sleep(0.2)
    else:
        raise RuntimeError('平台设置初始化失败，请检查数据库')


def get_ad_connection():
    if not runtime()['AD_SERVER']:
        raise LDAPException('请先在系统设置中配置 AD 连接')
    if runtime()['VERIFIED_AD']:
        return enterprise.directory(runtime())
    # Existing installations without a CA retain their legacy binding until a verified connection is saved.
    tls_config = ldap3.Tls(validate=0)
    server = ldap3.Server(
        runtime()['AD_SERVER'],
        port=runtime()['AD_PORT'],
        use_ssl=True,
        tls=tls_config,
        get_info=ldap3.ALL
    )
    return ldap3.Connection(
        server,
        user=runtime()['AD_BIND_USER'],
        password=runtime()['AD_BIND_PASSWORD'],
        authentication=ldap3.SIMPLE,
        auto_bind=True
    )


def send_email(to_email, subject, html_body):
    """通用发邮件函数，注册验证码和重置链接都用这个"""
    msg = MIMEMultipart('alternative')
    msg['Subject'] = subject
    msg['From'] = runtime()['MAIL_USERNAME']
    msg['To'] = to_email
    msg.attach(MIMEText(html_body, 'html', 'utf-8'))
    try:
        s = smtplib.SMTP_SSL(runtime()['MAIL_SERVER'], runtime()['MAIL_PORT'], context=ssl.create_default_context(), timeout=15)
        s.login(runtime()['MAIL_USERNAME'], runtime()['MAIL_PASSWORD'])
        s.sendmail(runtime()['MAIL_USERNAME'], to_email, msg.as_string())
        s.quit()
        return True
    except Exception as e:
        app.logger.error("邮件发送失败: %s", type(e).__name__)
        return False


def send_verification_email(to_email, code, employee_id, full_name):
    company = get_setting("company_name", "企业")
    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto;
                border: 1px solid #eee; border-radius: 8px; overflow: hidden;">
        <div style="background: #1677ff; padding: 20px; text-align: center;">
            <h2 style="color: white; margin: 0;">{escape(company)} · 员工账号注册</h2>
        </div>
        <div style="padding: 30px;">
            <p>您好，<strong>{full_name}</strong>，</p>
            <p>您正在为工号 <strong>{employee_id}</strong> 注册公司域账号。</p>
            <p>您的验证码是：</p>
            <div style="background: #f5f5f5; padding: 20px; text-align: center;
                        border-radius: 8px; margin: 20px 0;">
                <span style="font-size: 36px; font-weight: bold;
                             letter-spacing: 8px; color: #1677ff;">{code}</span>
            </div>
            <p style="color: #666;">验证码 <strong>5分钟</strong> 内有效，请勿泄露给他人。</p>
            <p style="color: #999; font-size: 12px;">如非本人操作，请忽略此邮件。</p>
        </div>
        <div style="background: #f9f9f9; padding: 12px; text-align: center;
                    font-size: 12px; color: #999;">
            {escape(company)} IT部门 · 此邮件由系统自动发送，请勿回复
        </div>
    </div>
    """
    return send_email(to_email, f'【{company}】账号注册验证码：{code}', html)


def send_reset_email(to_email, employee_id, reset_link):
    company = get_setting('company_name', '企业')
    """发送密码重置链接邮件，链接30分钟有效"""
    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto;
                border: 1px solid #eee; border-radius: 8px; overflow: hidden;">
        <div style="background: #1677ff; padding: 20px; text-align: center;">
            <h2 style="color: white; margin: 0;">{escape(company)} · 密码重置申请</h2>
        </div>
        <div style="padding: 30px;">
            <p>您好，</p>
            <p>我们收到了工号 <strong>{employee_id}</strong> 的密码重置申请。</p>
            <p>请点击下方按钮重置密码：</p>
            <div style="text-align: center; margin: 30px 0;">
                <a href="{reset_link}"
                   style="background: #ff7a00; color: white; padding: 12px 32px;
                          border-radius: 8px; text-decoration: none; font-size: 16px;">
                    点击重置密码
                </a>
            </div>
            <p style="color: #666;">此链接 <strong>30分钟</strong> 内有效，过期需重新申请。</p>
            <p style="color: #999; font-size: 12px;">如非本人操作，请忽略此邮件，账号不会有任何变化。</p>
            <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">
            <p style="color: #999; font-size: 12px;">
                如按钮无法点击，请复制以下链接到浏览器：<br>
                <span style="color: #1677ff;">{reset_link}</span>
            </p>
        </div>
        <div style="background: #f9f9f9; padding: 12px; text-align: center;
                    font-size: 12px; color: #999;">
            {escape(company)} IT部门 · 此邮件由系统自动发送，请勿回复
        </div>
    </div>
    """
    return send_email(to_email, f'【{company}】密码重置链接', html)


def send_reset_success_email(to_email, employee_id, full_name):
    company = get_setting('company_name', '企业')
    """
    密码修改成功后发通知邮件
    只告知修改时间和登录方式，不包含密码内容（安全规范）
    """
    now_str = local_now().strftime('%Y-%m-%d %H:%M:%S')
    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto;
                border: 1px solid #eee; border-radius: 8px; overflow: hidden;">
        <div style="background: #1677ff; padding: 20px; text-align: center;">
            <h2 style="color: white; margin: 0;">{escape(company)} · 密码修改成功通知</h2>
        </div>
        <div style="padding: 30px;">
            <p>您好，<strong>{full_name}</strong>，</p>
            <p>您的公司域账号密码已于 <strong>{now_str}</strong> 修改成功。</p>
            <div style="background: #f6ffed; border: 1px solid #b7eb8f;
                        border-radius: 8px; padding: 20px; margin: 20px 0;">
                <p style="margin: 0 0 8px 0;"><strong>✅ 登录信息：</strong></p>
                <p style="margin: 0 0 4px 0;">🖥️ 登录方式：开机后使用域账号登录公司电脑</p>
                <p style="margin: 0 0 4px 0;">👤 登录工号：<strong>{employee_id}</strong></p>
                <p style="margin: 0;">🔑 登录密码：您刚刚设置的新密码</p>
            </div>
            <p style="color: #666;">如非本人操作，请立即联系IT部门处理。</p>
        </div>
        <div style="background: #f9f9f9; padding: 12px; text-align: center;
                    font-size: 12px; color: #999;">
            {escape(company)} IT部门 · 此邮件由系统自动发送，请勿回复
        </div>
    </div>
    """
    return send_email(to_email, f'【{company}】密码修改成功通知', html)

def send_register_success_email(to_email, employee_id, full_name):
    company = get_setting('company_name', '企业')
    """
    注册成功后发通知邮件
    包含登录信息 + 邮箱提醒（此邮箱用于找回密码）
    """
    now_str = local_now().strftime('%Y-%m-%d %H:%M:%S')
    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto;
                border: 1px solid #eee; border-radius: 8px; overflow: hidden;">
        <div style="background: #1677ff; padding: 20px; text-align: center;">
            <h2 style="color: white; margin: 0;">{escape(company)} · 账号注册成功通知</h2>
        </div>
        <div style="padding: 30px;">
            <p>您好，<strong>{full_name}</strong>，</p>
            <p>您的公司域账号已于 <strong>{now_str}</strong> 注册成功，以下是您的登录信息：</p>
            <div style="background: #f6ffed; border: 1px solid #b7eb8f;
                        border-radius: 8px; padding: 20px; margin: 20px 0;">
                <p style="margin: 0 0 8px 0;"><strong>✅ 登录信息：</strong></p>
                <p style="margin: 0 0 4px 0;">🖥️ 登录方式：开机后使用域账号登录公司电脑</p>
                <p style="margin: 0 0 4px 0;">👤 登录工号：<strong>{employee_id}</strong></p>
                <p style="margin: 0;">🔑 登录密码：您刚刚设置的密码</p>
            </div>
            <div style="background: #fff7e6; border: 1px solid #ffd591;
                        border-radius: 8px; padding: 20px; margin: 20px 0;">
                <p style="margin: 0 0 8px 0;"><strong>⚠️ 重要提醒：</strong></p>
                <p style="margin: 0 0 4px 0;">📧 您的找回密码邮箱：<strong>{to_email}</strong></p>
                <p style="margin: 0; color: #d46b08;">此邮箱是您唯一的密码找回方式，请务必牢记并确保可正常收件。如需更换邮箱，请联系IT部门。</p>
            </div>
            <p style="color: #666;">如非本人操作，请立即联系IT部门处理。</p>
        </div>
        <div style="background: #f9f9f9; padding: 12px; text-align: center;
                    font-size: 12px; color: #999;">
            {escape(company)} IT部门 · 此邮件由系统自动发送，请勿回复
        </div>
    </div>
    """
    return send_email(to_email, f'【{company}】账号注册成功通知', html)


def password_change_origin():
    # The public origin comes from deployment settings, never a request Host header.
    url = (runtime()['PASSWORD_CHANGE_BASE_URL'] or runtime()['BASE_URL'] or '').strip()
    parts = urlsplit(url)
    if (parts.scheme not in ('http', 'https') or not parts.hostname or parts.username is not None or
            parts.path not in ('', '/') or parts.query or parts.fragment):
        return ''
    default_port = ':443' if parts.scheme == 'https' else ':80'
    return parts.scheme + '://' + parts.netloc.lower().removesuffix(default_port)


def send_password_expire_email(to_email, employee_id, full_name, expire_at, days_left):
    """发送密码到期提醒邮件。"""
    company_name = get_setting('company_name', '企业')
    security_brand = escape(get_setting('security_brand', f'{company_name}安全提醒'))
    security_notice = escape(get_setting('security_notice', '为了保障公司账号安全，请及时修改密码。'))
    origin = password_change_origin()
    action = '<p>请在已连接公司网络的 Windows 电脑上按 Ctrl + Alt + Delete，选择「更改密码」。</p>'
    if origin:
        # The fragment only prefills the form. It is not a credential or a reset token.
        change_url = escape(f"{origin}/change-password#" + urlencode({'employee_id': employee_id}))
        action = f"""
            <p style="margin:22px 0 14px;"><a href="{change_url}" style="display:inline-block;background:#1677ff;color:white;padding:10px 20px;border-radius:6px;text-decoration:none;">立即修改密码</a></p>
            <p style="font-size:14px;">忘记原密码？<a href="{escape(origin)}/reset">找回密码</a></p>"""
    expiry = f'{days_left} 天后到期' if days_left > 0 else ('今天到期' if days_left == 0 else '已到期')
    expire_str = expire_at.strftime('%Y-%m-%d')
    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 560px; margin: 0 auto;
                border: 1px solid #eee; border-radius: 8px; overflow: hidden;">
        <div style="background: #1a1a2e; padding: 20px; text-align: center;">
            <h2 style="color: white; margin: 0;">{security_brand}</h2>
        </div>
        <div style="padding: 28px;">
            <p>您好，<strong>{escape(full_name or employee_id)}</strong>：</p>
            <p>您的域账号 <strong>{escape(employee_id)}</strong> 密码<strong>{expiry}</strong>。</p>
            <p>到期日期：<strong>{expire_str}</strong></p>
            <div style="background:#fff7e6;border:1px solid #ffd591;border-radius:8px;padding:16px;margin:18px 0;color:#8a4b00;">
                {security_notice}
            </div>
            {action}
            <p style="color:#999;font-size:12px;">如您已修改密码，请忽略本邮件。</p>
        </div>
        <div style="background:#f9f9f9;padding:12px;text-align:center;font-size:12px;color:#999;">
            {escape(company_name)} IT部门 · 此邮件由系统自动发送，请勿回复
        </div>
    </div>
    """
    return send_email(to_email, f'【{company_name}】密码到期提醒：{expiry}', html)


def parse_reminder_days():
    days = []
    for item in str(get_setting('password_reminder_days', '15,7,1')).split(','):
        item = item.strip()
        if item.isdigit():
            value = int(item)
            if value not in days:
                days.append(value)
    return sorted(days, reverse=True)


def build_password_expire_rows(conn, max_age_days=None):
    """Return password expiry rows using AD pwdLastSet + real domain maxPwdAge."""
    max_age_days = max_age_days or get_effective_password_max_age_days(conn)
    remind_days = parse_reminder_days()
    today = local_now().date()
    conn.search(
        search_base=runtime()['AD_BASE_DN'],
        search_filter=employee_filter(),
        search_scope=ldap3.SUBTREE,
        attributes=[
            'sAMAccountName', 'description', 'mail', 'userAccountControl',
            'pwdLastSet', 'msDS-UserPasswordExpiryTimeComputed',
            'lastLogon', 'lastLogonTimestamp', 'logonCount'
        ]
    )
    rows = []
    for entry in conn.entries:
        employee_id = get_entry_text(entry, 'sAMAccountName')
        full_name = get_entry_text(entry, 'description', employee_id)
        email = get_entry_text(entry, 'mail')
        uac = int(get_entry_text(entry, 'userAccountControl', '512') or 512)
        is_disabled = bool(uac & 2)
        password_never_expires = bool(uac & 65536)
        has_logged, login_count, last_logon_dt, last_logon = login_status_from_ad(entry)
        pwd_dt = ad_filetime_to_datetime(getattr(entry, 'pwdLastSet', None))
        expire_at = None
        days_left = None
        status = '无法计算'
        skip_reason = ''

        if is_disabled:
            skip_reason = '账号已禁用'
        elif password_never_expires:
            skip_reason = '密码永不过期'
        elif not email:
            skip_reason = '未绑定邮箱'
        elif not has_logged:
            skip_reason = '从未登录'
        elif not pwd_dt:
            skip_reason = '无密码修改时间'
        else:
            expire_at = get_user_password_expiry_datetime(entry, max_age_days)
            if not expire_at:
                skip_reason = '未读取到密码到期时间'
                rows.append({
                    'employee_id': employee_id,
                    'full_name': full_name,
                    'email': email or '',
                    'account_status': '已禁用' if is_disabled else '正常',
                    'last_logon': last_logon,
                    'login_count': login_count,
                    'pwd_last_set': pwd_dt.strftime('%Y-%m-%d %H:%M:%S') if pwd_dt else '',
                    'expire_at': '',
                    'days_left': None,
                    'days_left_label': '-',
                    'will_send': False,
                    'skip_reason': skip_reason,
                    'status': '无需发送',
                    'password_never_expires': password_never_expires,
                    'last_reminder_at': '',
                    'last_reminder_result': ''
                })
                continue
            days_left = (expire_at.date() - today).days
            if days_left < 0:
                status = '已到期'
            elif days_left in remind_days:
                status = '即将到期'
            else:
                status = '未到提醒日'

        will_send = bool(not skip_reason and days_left in remind_days)
        if not skip_reason and not will_send:
            skip_reason = '不在提醒天数'
        latest_log = PasswordExpireReminderLog.query.filter_by(
            employee_id=employee_id
        ).order_by(PasswordExpireReminderLog.created_at.desc()).first()
        rows.append({
            'employee_id': employee_id,
            'full_name': full_name,
            'email': email or '',
            'account_status': '已禁用' if is_disabled else '正常',
            'last_logon': last_logon,
            'login_count': login_count,
            'pwd_last_set': pwd_dt.strftime('%Y-%m-%d %H:%M:%S') if pwd_dt else '',
            'expire_at': expire_at.strftime('%Y-%m-%d %H:%M:%S') if expire_at else '',
            'days_left': days_left,
            'days_left_label': f'{days_left}天' if days_left is not None else '-',
            'will_send': will_send,
            'skip_reason': '' if will_send else skip_reason,
            'status': status if (will_send or not skip_reason) else '无需发送',
            'password_never_expires': password_never_expires,
            'last_reminder_at': fmt_local_dt(latest_log.created_at) if latest_log else '',
            'last_reminder_result': latest_log.message if latest_log else ''
        })
    rows.sort(key=lambda row: (row['days_left'] is None, row['days_left'] if row['days_left'] is not None else 999999, row['employee_id']))
    return rows, max_age_days, remind_days




def create_ad_user(
    employee_id, email, password, full_name, department,
    manager_name='', job_title='', note=''
):
    """
    在AD里创建用户账号
    - employee_id: 工号，作为登录名
    - email: 员工邮箱
    - password: 初始密码
    - full_name: 真实姓名，存到description字段
    - department: 部门，存到department字段
    """
    try:
        conn = get_ad_connection()

        # 检查工号是否已存在
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={employee_id})',
            search_scope=ldap3.SUBTREE
        )
        if conn.entries:
            return False, "工号已存在，请联系IT部门"

        user_dn = f"cn={employee_id},{runtime()['AD_USER_OU']}"
        attributes = build_user_attributes(employee_id, email, password, full_name, department,
                                           manager_name=manager_name, job_title=job_title, note=note, suffix=upn_suffix())

        conn.add(user_dn, attributes=attributes)

        if conn.result['result'] == 0:
            conn.unbind()
            return True, "账号创建成功"
        else:
            app.logger.error(f"AD创建用户失败: {conn.result}")
            conn.unbind()
            return False, f"AD创建失败: {conn.result.get('description', '未知错误')}"

    except LDAPException as e:
        app.logger.error(f"LDAP连接异常: {e}")
        return False, "连接AD服务器失败，请联系IT"
    except Exception as e:
        app.logger.error(f"创建AD用户未知错误: {e}")
        return False, "系统错误，请联系IT"


def ad_employee_id_exists(employee_id):
    """检查工号是否已经存在于AD。调用前必须先校验工号格式。"""
    conn = get_ad_connection()
    try:
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={employee_id}))',
            search_scope=ldap3.SUBTREE,
            attributes=['sAMAccountName']
        )
        return bool(conn.entries)
    finally:
        conn.unbind()


EMPLOYEE_ID_SEQUENCE_LAST_ISSUED_KEY = 'employee_id_sequence_last_issued'


def employee_id_sequence_number(employee_id):
    """返回正式新员工序列号；历史随机工号不参与顺序发放。"""
    if not is_valid_employee_id(employee_id):
        return None
    number = int(employee_id[len(runtime()['EMPLOYEE_PREFIX']):])
    if runtime()['SEQUENCE_START'] <= number <= runtime()['SEQUENCE_END']:
        return number
    return None


def ad_employee_ids_in_sequence():
    """读取整个域中已使用的新员工序列工号。"""
    conn = get_ad_connection()
    try:
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=employee_filter(),
            search_scope=ldap3.SUBTREE,
            attributes=['sAMAccountName']
        )
        return {
            get_entry_text(entry, 'sAMAccountName').lower()
            for entry in conn.entries
            if employee_id_sequence_number(get_entry_text(entry, 'sAMAccountName')) is not None
        }
    finally:
        conn.unbind()


def reserve_specific_employee_id(employee_id, admin_username, check_ad=True):
    """预留指定工号；数据库唯一约束负责阻止多worker并发重复。"""
    target = EmployeeAccountProvision.query.filter_by(employee_id=employee_id).first()
    if target:
        if target.created_by == admin_username and target.status == 'reserved':
            return target
        raise ValueError('该工号已被使用，请更换工号')
    if check_ad and ad_employee_id_exists(employee_id):
        raise ValueError('该工号已存在于AD，请更换工号')

    existing = EmployeeAccountProvision.query.filter_by(
        created_by=admin_username,
        status='reserved'
    ).order_by(EmployeeAccountProvision.created_at.desc()).first()
    if existing:
        existing.employee_id = employee_id
        existing.reservation_token = secrets.token_hex(24)
        existing.message = '工号已预留'
        try:
            db.session.commit()
            return existing
        except IntegrityError:
            db.session.rollback()
            raise ValueError('该工号刚刚被其他操作占用，请更换工号')

    record = EmployeeAccountProvision(
        employee_id=employee_id,
        reservation_token=secrets.token_hex(24),
        status='reserved',
        message='工号已预留',
        created_by=admin_username
    )
    db.session.add(record)
    try:
        db.session.commit()
        return record
    except IntegrityError:
        db.session.rollback()
        raise ValueError('该工号刚刚被其他操作占用，请更换工号')


def reserve_next_employee_id(admin_username):
    """按规则保留独立游标，旧版编号沿用原游标。"""
    cfg = runtime()
    prefix, digits = cfg['EMPLOYEE_PREFIX'], cfg['EMPLOYEE_DIGITS']
    start, end = cfg['SEQUENCE_START'], cfg['SEQUENCE_END']
    key = EMPLOYEE_ID_SEQUENCE_LAST_ISSUED_KEY
    if (prefix, digits) != ('wfq', 6):
        key += f':{prefix}:{digits}'
    for _ in range(12):
        ad_employee_ids = ad_employee_ids_in_sequence()
        setting = SystemSetting.query.filter_by(
            key=key
        ).first()
        try:
            last_issued = int(setting.value) if setting else start - 1
        except (TypeError, ValueError):
            raise RuntimeError('工号游标异常，请核对发放记录') from None

        existing = EmployeeAccountProvision.query.filter_by(
            created_by=admin_username,
            status='reserved'
        ).order_by(EmployeeAccountProvision.created_at.desc()).first()
        existing_number = employee_id_sequence_number(existing.employee_id) if existing else None
        if (
            existing
            and existing_number == last_issued
            and existing.employee_id.lower() not in ad_employee_ids
        ):
            return existing

        provision_ids = {
            row.employee_id.lower()
            for row in EmployeeAccountProvision.query.with_entities(
                EmployeeAccountProvision.employee_id
            ).all()
            if employee_id_sequence_number(row.employee_id) is not None
        }
        occupied_ids = ad_employee_ids | provision_ids
        next_number = max(last_issued + 1, start)
        while (
            next_number <= end
            and f'{prefix}{next_number:0{digits}d}' in occupied_ids
        ):
            next_number += 1
        if next_number > end:
            raise RuntimeError('工号序列已用完')
        employee_id = f'{prefix}{next_number:0{digits}d}'
        try:
            record = reserve_specific_employee_id(employee_id, admin_username, check_ad=False)
            set_setting(key, next_number)
            db.session.commit()
            return record
        except ValueError:
            continue
    raise RuntimeError('顺序工号生成冲突，请稍后重试')


def change_own_ad_password(employee_id, old_password, new_password):
    """Look up the DN over verified LDAPS. Only the employee connection can write."""
    lookup = user = None
    submitted = False
    rejected = ('change_rejected', '工号或原密码不正确，或账号暂时无法登录。请核对后再试。', 400)
    try:
        lookup = get_gpo_ad_connection()
        lookup.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={ldap_escape(employee_id)}))',
            attributes=['userAccountControl'], size_limit=2
        )
        if lookup.result['result'] != 0:
            return 'change_failed', '暂时无法查询域账号，请稍后再试。', 503
        if len(lookup.entries) != 1 or int(get_entry_text(lookup.entries[0], 'userAccountControl', '2')) & 2:
            return rejected
        dn = lookup.entries[0].entry_dn
        user = ldap3.Connection(lookup.server, user=dn, password=old_password, authentication=ldap3.SIMPLE,
                                auto_referrals=False, receive_timeout=15)
        if not user.bind():
            if user.result.get('result') == 49:
                if re.search(r'\bdata (532|773)\b', user.result.get('message', ''), re.I):
                    return 'change_rejected', '密码已过期或须在登录时更改，请使用「找回密码」或联系 IT。', 400
                return rejected
            return 'change_failed', '域账号验证暂不可用，请稍后再试。', 503
        submitted = True
        if user.extend.microsoft.modify_password(dn, new_password, old_password=old_password):
            return 'change_success', '密码修改成功，下次登录请使用新密码。', 200
        diagnostic = user.result.get('message', '')
        if '0000052D' in diagnostic.upper() or user.result.get('result') == 19:
            return 'change_failed', '新密码不符合域策略，请避免包含工号、姓名或近期使用过的密码。', 400
        return 'change_failed', '域控未允许本次改密，请联系 IT。', 403
    except (LDAPException, OSError, ValueError) as exc:
        # Log only the stage and exception type, never a potentially sensitive LDAP message.
        reset_logger.error('自助改密 LDAPS 异常 | 已提交请求:%s | 类型:%s', submitted, type(exc).__name__)
        if not submitted:
            return 'change_failed', '暂时无法安全连接域控，密码未修改，请联系 IT。', 503
        return 'change_failed', '未能确认改密结果，请勿重复提交，请联系 IT 核实。', 503
    finally:
        for conn in (user, lookup):
            if conn is not None:
                with suppress(LDAPException, OSError):
                    conn.unbind()


def reset_ad_password(employee_id, new_password):
    """
    修改AD里已存在用户的密码
    先搜到用户DN，再用MODIFY_REPLACE替换，不需要知道旧密码
    返回 (是否成功, 消息)
    """
    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={employee_id})',
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'description']  # 同时取姓名，发通知邮件用
        )
        if not conn.entries:
            conn.unbind()
            return False, "用户不存在", None

        user_dn = str(conn.entries[0].distinguishedName)
        # 取姓名，发成功通知邮件用；取不到就用工号代替
        full_name = str(conn.entries[0].description) if conn.entries[0].description else employee_id

        unicode_password = ('"%s"' % new_password).encode('utf-16-le')
        conn.modify(user_dn, {'unicodePwd': [(ldap3.MODIFY_REPLACE, [unicode_password])]})

        if conn.result['result'] == 0:
            conn.unbind()
            return True, "密码修改成功", full_name
        else:
            app.logger.error("修改AD密码失败: %s", conn.result['result'])
            conn.unbind()
            return False, f"密码修改失败: {conn.result.get('description', '未知错误')}", None

    except LDAPException as e:
        app.logger.error("重置密码LDAP异常: %s", type(e).__name__)
        return False, "连接AD服务器失败，请联系IT", None
    except Exception as e:
        app.logger.error("重置密码未知错误: %s", type(e).__name__)
        return False, "系统错误，请联系IT", None


def force_password_change_next_login(employee_id):
    """把 AD 用户 pwdLastSet 置 0，并立即反查确认。"""
    conn = get_ad_connection()
    try:
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={ldap_escape(employee_id)})',
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'pwdLastSet']
        )
        if not conn.entries:
            return False, '用户不存在'

        user_dn = str(conn.entries[0].distinguishedName)
        last_error = '未知错误'
        for pwd_value in (0, '0'):
            conn.modify(user_dn, {'pwdLastSet': [(ldap3.MODIFY_REPLACE, [pwd_value])]})
            if conn.result['result'] == 0:
                conn.search(
                    search_base=user_dn,
                    search_filter='(objectClass=user)',
                    search_scope=ldap3.BASE,
                    attributes=['pwdLastSet']
                )
                current_value = get_entry_text(conn.entries[0], 'pwdLastSet', '') if conn.entries else ''
                if current_value == '0' or current_value.startswith('1601-01-01'):
                    return True, ''
                return False, f'AD返回成功，但pwdLastSet反查仍为 {current_value or "空"}'
            last_error = conn.result.get('message') or conn.result.get('description') or str(conn.result)
        return False, last_error
    finally:
        conn.unbind()


# ============================================================
# 路由 - API接口（页面由 nginx 静态托管 static/ 目录）
# ============================================================

@app.route('/api/send_code', methods=['POST'])
@limiter.limit("3 per minute")
def send_code():
    """注册：发送邮箱验证码"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    email = data.get('email', '').strip().lower()
    full_name = data.get('full_name', '').strip()
    department = data.get('department', '').strip()
    client_ip = request.remote_addr

    if not is_valid_employee_id(employee_id):
        return jsonify({'success': False, 'message': '工号格式不符合企业设置'})
    if not is_valid_email(email):
        return jsonify({'success': False, 'message': '邮箱格式不正确'})
    if not valid_profile_text(full_name):
        return jsonify({'success': False, 'message': '姓名请填写 1 至 50 个有效字符'})
    if not valid_profile_text(department):
        return jsonify({'success': False, 'message': '部门请填写 1 至 50 个有效字符'})

    # 1分钟内发过就不重复发
    one_minute_ago = datetime.utcnow() - timedelta(minutes=1)
    if VerificationCode.query.filter_by(employee_id=employee_id).filter(
        VerificationCode.created_at > one_minute_ago
    ).first():
        return jsonify({'success': False, 'message': '发送太频繁，请1分钟后再试'})

    code = generate_code()
    db.session.add(VerificationCode(email=email, employee_id=employee_id, code=code))
    db.session.commit()

    # 写日志
    register_logger.info(f"发送验证码 | 工号:{employee_id} | 姓名:{full_name} | 部门:{department} | 邮箱:{email} | IP:{client_ip}")

    if send_verification_email(email, code, employee_id, full_name):
        return jsonify({'success': True, 'message': f'验证码已发送到 {email}'})
    return jsonify({'success': False, 'message': '邮件发送失败，请检查邮箱地址或联系IT'})


@app.route('/api/register', methods=['POST'])
@limiter.limit("5 per minute")
def register():
    """注册：提交注册，验证码通过后创建AD账号"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    if not is_valid_employee_id(employee_id):
        return jsonify(success=False, message='工号格式不符合企业设置')
    email = data.get('email', '').strip().lower()
    code = data.get('code', '').strip()
    full_name = data.get('full_name', '').strip()
    department = data.get('department', '').strip()   # 新增：部门
    password = data.get('password', '').strip()
    confirm_password = data.get('confirm_password', '').strip()
    client_ip = request.remote_addr

    # 基础校验
    if not all([employee_id, email, code, full_name, department, password]):
        return jsonify({'success': False, 'message': '请填写所有必填项'})
    if not is_valid_ad_account_name(employee_id):
        return jsonify({'success': False, 'message': '账号名格式不正确'})
    if not is_valid_email(email):
        return jsonify({'success': False, 'message': '邮箱格式不正确'})
    if password != confirm_password:
        return jsonify({'success': False, 'message': '两次密码不一致'})

    # 姓名校验
    if not valid_profile_text(full_name):
        return jsonify({'success': False, 'message': '姓名请填写 1 至 50 个有效字符'})

    # 部门校验
    if not valid_profile_text(department):
        return jsonify({'success': False, 'message': '部门请填写 1 至 50 个有效字符'})

    ok, err = validate_password(password)
    if not ok:
        return jsonify({'success': False, 'message': err})

    # 验证码校验
    five_minutes_ago = datetime.utcnow() - timedelta(minutes=5)
    verify_record = VerificationCode.query.filter_by(
        employee_id=employee_id, email=email, code=code, is_used=False
    ).filter(VerificationCode.created_at > five_minutes_ago
    ).order_by(VerificationCode.created_at.desc()).first()

    if not verify_record:
        return jsonify({'success': False, 'message': '验证码错误或已过期，请重新获取'})

    # 创建AD账号
    success, message = create_ad_user(employee_id, email, password, full_name, department)

    # 写数据库日志
    db.session.add(RegisterLog(
        email=email, employee_id=employee_id,
        status='success' if success else 'failed',
        message=message, ip_address=client_ip
    ))
    if success:
        verify_record.is_used = True
    db.session.commit()

    # 写文件日志
    if success:
        register_logger.info(
            f"注册成功 | 工号:{employee_id} | 姓名:{full_name} | "
            f"部门:{department} | 邮箱:{email} | IP:{client_ip}"
        )
        send_register_success_email(email, employee_id, full_name)
    else:
        register_logger.warning(
            f"注册失败 | 工号:{employee_id} | 邮箱:{email} | "
            f"原因:{message} | IP:{client_ip}"
        )

    return jsonify({'success': success, 'message': message})


def password_change_ip():
    # The private Gunicorn port is behind nginx, which replaces X-Real-IP.
    try:
        return str(ip_address(request.headers.get('X-Real-IP', '')))
    except ValueError:
        return get_remote_address()


@app.route('/api/change-password', methods=['GET', 'POST'])
@limiter.limit('10 per minute', key_func=password_change_ip, per_method=True)
def change_password():
    origin = password_change_origin()
    scheme = request.headers.get('X-Forwarded-Proto', request.scheme)
    host = request.host.lower().removesuffix(':443' if scheme == 'https' else ':80')
    if not origin or f'{scheme}://{host}' != origin:
        return jsonify(success=False, message='请使用最新到期提醒邮件中的改密地址。'), 403
    if request.method == 'GET':
        return jsonify(success=True, origin=origin), 200, {'Cache-Control': 'no-store'}
    if request.headers.get('Origin') != origin:
        return jsonify(success=False, message='请从公司改密页面提交。'), 403
    data = request.get_json(silent=True)
    fields = ('employee_id', 'old_password', 'new_password', 'confirm_password')
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) and data[k] for k in fields):
        return jsonify(success=False, message='请填写工号、原密码和两次新密码。'), 400
    employee_id = data['employee_id'].strip().lower()
    if not is_valid_employee_id(employee_id):
        return jsonify(success=False, message='请输入正确的工号。'), 400
    old, new = data['old_password'], data['new_password']
    if new != data['confirm_password']:
        return jsonify(success=False, message='两次输入的新密码不一致。'), 400
    if new == old:
        return jsonify(success=False, message='新密码不能与原密码相同。'), 400
    valid, error = validate_password(new)
    if not valid:
        return jsonify(success=False, message=error), 400

    # Reserve a slot before binding. The SQLite write serializes concurrent Gunicorn workers.
    client_ip = password_change_ip()
    attempt = RegisterLog(employee_id=employee_id, status='change_pending',
                          message='自助改密结果待确认', ip_address=client_ip)
    db.session.add(attempt)
    db.session.flush()
    attempts = RegisterLog.query.filter(
        RegisterLog.employee_id == employee_id,
        RegisterLog.status.in_(['change_rejected', 'change_pending']),
        RegisterLog.created_at >= datetime.utcnow() - timedelta(minutes=30)
    ).count()
    if attempts > 3:
        db.session.rollback()
        return jsonify(success=False, message='尝试次数过多，请 30 分钟后再试或使用「找回密码」。'), 429
    db.session.commit()

    status, message, code = change_own_ad_password(employee_id, old, new)
    success = status == 'change_success'
    reset_logger.info('自助改密 | 工号:%s | 结果:%s | IP:%s', employee_id, status, client_ip)
    try:
        attempt.status, attempt.message = status, message
        if success:
            PasswordResetToken.query.filter_by(employee_id=employee_id, is_used=False).update({'is_used': True})
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        reset_logger.error('自助改密结果记录失败 | 工号:%s | 结果:%s', employee_id, status)
    return jsonify(success=success, message=message), code


@app.route('/api/reset/request', methods=['POST'])
@limiter.limit("3 per minute")
def reset_request():
    """忘记密码第一步：验证工号存在，发重置链接到邮箱"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    email = data.get('email', '').strip().lower()
    client_ip = request.remote_addr

    if not is_valid_employee_id(employee_id):
        return jsonify({'success': False, 'message': '工号格式不正确'})
    if not is_valid_email(email):
        return jsonify({'success': False, 'message': '邮箱格式不正确'})

    # 去AD验证工号是否存在，同时取出邮箱做校验
    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={employee_id})',
            search_scope=ldap3.SUBTREE,
            attributes=['sAMAccountName', 'mail']  # 取mail字段用于校验
        )
        if not conn.entries:
            conn.unbind()
            reset_logger.warning(
                f"重置密码-工号不存在 | 工号:{employee_id} | IP:{client_ip}"
            )
            return jsonify({'success': False, 'message': '工号不存在，请确认后重试'})

        # 取AD里存的邮箱
        ad_mail_raw = conn.entries[0].mail
        ad_mail = str(ad_mail_raw).strip().lower() if ad_mail_raw else ''
        conn.unbind()

        # AD邮箱为空：说明IT还没给这个账号绑定邮箱
        if not ad_mail or ad_mail == 'none':
            reset_logger.warning(
                f"重置密码-AD邮箱为空 | 工号:{employee_id} | IP:{client_ip}"
            )
            return jsonify({
                'success': False,
                'message': '您的账号尚未绑定找回密码邮箱，请联系IT管理员（袁玉杰）进行处理'
            })

        # AD有邮箱，但用户填的邮箱对不上
        if ad_mail != email:
            # 分析AD邮箱的后缀，给出针对性提示
            ad_domain = ad_mail.split('@')[-1] if '@' in ad_mail else ''
            reset_logger.warning(
                f"重置密码-邮箱不匹配 | 工号:{employee_id} | "
                f"填写:{email} | AD中:{ad_mail} | IP:{client_ip}"
            )
            return jsonify({
                'success': False,
                'message': f'邮箱不正确，您注册时绑定的邮箱后缀为 @{ad_domain}，请使用该邮箱重试'
            })

    except Exception as e:
        app.logger.error(f"重置查询AD失败: {e}")
        return jsonify({'success': False, 'message': '连接AD失败，请联系IT'})

    # 30分钟内已发过就不重复发
    thirty_minutes_ago = datetime.utcnow() - timedelta(minutes=30)
    if PasswordResetToken.query.filter_by(
        employee_id=employee_id, is_used=False
    ).filter(PasswordResetToken.created_at > thirty_minutes_ago).first():
        return jsonify({'success': False, 'message': '重置链接已发送，请检查邮箱，30分钟内有效'})

    token = generate_token()
    expires_at = datetime.utcnow() + timedelta(minutes=30)
    db.session.add(PasswordResetToken(
        employee_id=employee_id, email=email,
        token=token, expires_at=expires_at
    ))
    db.session.commit()

    reset_link = f"{runtime()['BASE_URL']}/reset/confirm?token={token}"
    reset_logger.info(f"申请重置密码 | 工号:{employee_id} | 邮箱:{email} | IP:{client_ip}")

    if send_reset_email(email, employee_id, reset_link):
        return jsonify({'success': True, 'message': f'重置链接已发送到 {email}，30分钟内有效'})
    PasswordResetToken.query.filter_by(token=token).update({'is_used': True})
    db.session.commit()
    return jsonify({'success': False, 'message': '邮件发送失败，请联系IT'})


@app.route('/api/reset/verify_token', methods=['POST'])
def verify_token():
    """忘记密码：验证token是否有效，前端页面加载时调用"""
    data = request.get_json()
    token = data.get('token', '').strip()

    if not token:
        return jsonify({'valid': False, 'message': '链接无效'})

    record = PasswordResetToken.query.filter_by(token=token, is_used=False).first()
    if not record:
        return jsonify({'valid': False, 'message': '链接无效或已使用，请重新申请'})
    if datetime.utcnow() > record.expires_at:
        return jsonify({'valid': False, 'message': '链接已过期（30分钟有效），请重新申请'})

    return jsonify({'valid': True, 'employee_id': record.employee_id})


@app.route('/api/reset/confirm', methods=['POST'])
@limiter.limit("5 per minute")
def reset_confirm():
    """忘记密码第二步：验证token，提交新密码，修改AD密码，发成功通知邮件"""
    data = request.get_json()
    token = data.get('token', '').strip()
    new_password = data.get('new_password', '').strip()
    confirm_password = data.get('confirm_password', '').strip()
    client_ip = request.remote_addr

    if not all([token, new_password, confirm_password]):
        return jsonify({'success': False, 'message': '请填写所有必填项'})
    if new_password != confirm_password:
        return jsonify({'success': False, 'message': '两次密码不一致'})

    ok, err = validate_password(new_password)
    if not ok:
        return jsonify({'success': False, 'message': err})

    # 二次验证token
    record = PasswordResetToken.query.filter_by(token=token, is_used=False).first()
    if not record:
        return jsonify({'success': False, 'message': '链接无效或已使用，请重新申请'})
    if datetime.utcnow() > record.expires_at:
        return jsonify({'success': False, 'message': '链接已过期，请重新申请'})

    # 在目录写入前原子领取，目录超时等结果不确定的情况也不重用链接。
    claimed = PasswordResetToken.query.filter_by(id=record.id, is_used=False).filter(
        PasswordResetToken.expires_at > datetime.utcnow()).update({'is_used': True}, synchronize_session=False)
    db.session.commit()
    if not claimed:
        return jsonify(success=False, message='链接已过期或已使用，请重新申请')
    success, message, full_name = reset_ad_password(record.employee_id, new_password)

    # 写数据库日志
    db.session.add(RegisterLog(
        email=record.email, employee_id=record.employee_id,
        status='reset_success' if success else 'reset_failed',
        message=message, ip_address=client_ip
    ))
    if success:
        PasswordResetToken.query.filter_by(employee_id=record.employee_id, is_used=False).update({'is_used': True})
    else:
        message += '，请重新申请重置链接'
    db.session.commit()

    # 写文件日志
    if success:
        reset_logger.info(
            f"重置密码成功 | 工号:{record.employee_id} | "
            f"邮箱:{record.email} | IP:{client_ip}"
        )
        send_reset_success_email(record.email, record.employee_id, full_name or record.employee_id)
    else:
        reset_logger.warning(
            f"重置密码失败 | 工号:{record.employee_id} | "
            f"原因:{message} | IP:{client_ip}"
        )

    return jsonify({'success': success, 'message': message})




# ============================================================
# 管理员后台 API（页面在 static/admin_login.html、admin_manage.html）
# ============================================================

def setup_available():
    return (not app.config['LEGACY_INSTALL'] and not AdminUser.query.first()
            and get_setting('installation_complete', '') != 'yes')


def setup_signer():
    return URLSafeTimedSerializer(app.secret_key, salt='admin-first-install')


@app.post('/api/admin/initialize')
@limiter.limit('5 per minute')
def initialize_admin():
    if not setup_available():
        return jsonify(success=False, message='初始化入口已关闭'), 403
    data = request.get_json(silent=True) or {}
    try:
        if setup_signer().loads(str(data.get('code', '')), max_age=3600) != 'setup':
            raise BadSignature('invalid')
    except BadSignature:
        return jsonify(success=False, message='初始化码错误或已过期'), 403
    name = str(data.get('username') or '').strip()
    password = data.get('password')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,50}', name) or not isinstance(password, str) or not 12 <= len(password) <= 128 or password != password.strip():
        return jsonify(success=False, message='账号限字母、数字、点、横杠和下划线；密码 12 至 128 位，首尾不能留空'), 400
    user = AdminUser(username=name, password_hash=generate_password_hash(password),
                     role='super_admin', permissions=','.join(ROLE_PERMISSIONS['super_admin']), created_by='setup')
    db.session.add_all([user, SystemSetting(key='installation_complete', value='yes')])
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify(success=False, message='初始化已完成，请登录'), 409
    start_admin_login_session(user)
    return jsonify(success=True)


@app.route('/api/admin/check', methods=['GET'])
def admin_check():
    """检查管理员是否已登录（静态管理页加载时调用）"""
    user = current_admin_user()
    if session.get('admin_logged_in') and not user:
        session.clear()
        return jsonify({'logged_in': False})
    if user and is_super_admin_user(user):
        enterprise_csrf_token()  # Backfill sessions created before the login change.
    return jsonify({
        'logged_in': bool(session.get('admin_logged_in')),
        'setup_required': setup_available(),
        'backup_csrf': session.setdefault('backup_csrf', secrets.token_urlsafe(32)) if user and is_super_admin_user(user) else None,
        'needs_ad': bool(user and is_super_admin_user(user) and not runtime()['AD_SERVER']),
        'employee_rule': employee_rule() if user else None,
        'links': {key: runtime()[key] for key in ('ASSET_URL', 'SHARE_URL', 'AD_URL')} if user else {},
        'username': session.get('admin_username'),
        'display_name': user.dingtalk_account.employee_name if user and user.dingtalk_account else None,
        'role': user.role if user else None,
        'permissions': user_permissions(user) if user else [],
        'settings': {
            'company_name': get_setting('company_name', '企业'),
            'admin_title': get_setting('admin_title', 'IT管理后台')
        }
    })


@app.route('/api/admin/login', methods=['POST'])
def admin_login():
    """
    管理员登录接口
    连续失败5次，锁定10分钟
    成功后在Session里标记已登录，Session有效期8小时
    """
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    client_ip = request.remote_addr

    user = AdminUser.query.filter_by(username=username, is_active=True).first()

    if user and check_password_hash(user.password_hash, password):
        start_admin_login_session(user)
        return jsonify({'success': True})
    else:
        db.session.add(AdminLoginLog(
            admin_username=username, success=False,
            message='账号或密码错误', ip_address=client_ip
        ))
        db.session.commit()
        admin_logger.warning(f"管理员登录失败 | 用户名:{username} | IP:{client_ip}")
        return jsonify({'success': False, 'message': '账号或密码错误'})


def dingtalk_digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def dingtalk_config():
    config = DingTalkConfig.load(runtime(), use_env=False)
    if config is None:
        raise DingTalkError('disabled')
    return config


def begin_dingtalk_login(embedded=False):
    config = dingtalk_config()
    if embedded:
        origin = request.headers.get('Origin')
        callback = urlsplit(config.redirect_uri)
        expected_origin = f'{callback.scheme}://{callback.netloc}'
        if (request.headers.get('X-Requested-With') != 'XMLHttpRequest'
                or (origin and origin != expected_origin)):
            raise DingTalkError('origin')
    previous_browser = session.get('dingtalk_browser')
    if previous_browser:
        DingTalkLoginState.query.filter_by(browser_hash=dingtalk_digest(previous_browser)).delete()
    DingTalkLoginState.query.filter(DingTalkLoginState.expires_at <= datetime.utcnow()).delete()
    browser = secrets.token_urlsafe(32)
    state = secrets.token_urlsafe(32)
    expires = datetime.utcnow() + timedelta(seconds=config.state_ttl)
    db.session.add(DingTalkLoginState(
        state_hash=dingtalk_digest(state), browser_hash=dingtalk_digest(browser),
        client_hash=dingtalk_digest(config.client_id), expires_at=expires
    ))
    db.session.commit()
    session['dingtalk_browser'] = browser
    return {
        'authorizationUrl': config.authorization_url(state, embedded),
        'redirectUri': config.redirect_uri, 'state': state,
        'expiresAt': int(time.time() * 1000) + config.state_ttl * 1000
    }


def resolve_dingtalk_account(config, union_id, employee_name):
    identity = dingtalk_digest(config.client_id + '\0' + union_id)
    binding = db.session.get(DingTalkAccount, identity)
    if not binding:
        user = AdminUser(
            username='dt_' + identity[:24], password_hash=generate_password_hash(secrets.token_urlsafe(48)),
            role='readonly', permissions='', is_active=True, created_by='dingtalk'
        )
        db.session.add(user)
        db.session.add(DingTalkAccount(
            identity_hash=identity, admin_user=user, employee_name=employee_name
        ))
        try:
            db.session.commit()
            return user
        except IntegrityError:
            # Concurrent first logins must resolve the same identity, never merge by name.
            db.session.rollback()
            binding = db.session.get(DingTalkAccount, identity)
            if not binding:
                raise DingTalkError('account') from None
    user = binding.admin_user
    if not user or not user.is_active:
        raise DingTalkError('account')
    return user


@app.after_request
def protect_dingtalk_response(response):
    if request.path.startswith('/api/admin/dingtalk/'):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Referrer-Policy'] = 'no-referrer'
    return response


@app.route('/api/admin/dingtalk/status', methods=['GET'])
def dingtalk_status():
    try:
        enabled = DingTalkConfig.load(runtime(), use_env=False) is not None
    except DingTalkError:
        enabled = False
    return jsonify({'enabled': enabled})


@app.route('/api/admin/dingtalk/login', methods=['GET'])
def dingtalk_login():
    try:
        authorization = begin_dingtalk_login()
        return redirect(authorization['authorizationUrl'])
    except DingTalkError as e:
        return redirect('/admin?' + urlencode({'dingtalkError': str(e)}))


@app.route('/api/admin/dingtalk/qr', methods=['POST'])
def dingtalk_qr():
    try:
        return jsonify(begin_dingtalk_login(embedded=True))
    except DingTalkError:
        return jsonify({'success': False, 'message': '无法初始化钉钉二维码，请检查登录域名和应用配置'}), 400


@app.route('/api/admin/dingtalk/callback', methods=['GET'])
def dingtalk_callback():
    try:
        config = dingtalk_config()
        state = request.args.get('state', '')
        browser = session.pop('dingtalk_browser', '')
        if (len(request.args.getlist('state')) != 1 or not re.fullmatch(r'[A-Za-z0-9_-]{43}', state)
                or not isinstance(browser, str) or not browser):
            raise DingTalkError('state')
        consumed = DingTalkLoginState.query.filter_by(
            state_hash=dingtalk_digest(state), browser_hash=dingtalk_digest(browser),
            client_hash=dingtalk_digest(config.client_id)
        ).filter(DingTalkLoginState.expires_at > datetime.utcnow()).delete(synchronize_session=False)
        db.session.commit()
        if consumed != 1:
            raise DingTalkError('state')
        auth_codes = request.args.getlist('authCode')
        codes = request.args.getlist('code')
        code = request.args.get('authCode') if auth_codes else request.args.get('code')
        if (request.args.get('error') is not None or len(auth_codes) > 1 or len(codes) > 1
                or not code or not code.strip() or len(code) > 2048):
            raise DingTalkError('authorization')
        union_id, employee_name = DingTalkClient(config).employee(code)
        user = resolve_dingtalk_account(config, union_id, employee_name)
        start_admin_login_session(user, '钉钉登录成功')
        return redirect('/admin/manage')
    except Exception as e:
        db.session.rollback()
        reason = str(e) if isinstance(e, DingTalkError) else 'provider'
        app.logger.warning('钉钉登录失败: %s', reason)
        try:
            db.session.add(AdminLoginLog(
                admin_username='dingtalk', success=False,
                message='钉钉登录失败: ' + reason, ip_address=request.remote_addr
            ))
            db.session.commit()
        except (IntegrityError, OperationalError):
            db.session.rollback()
        return redirect('/admin?' + urlencode({'dingtalkError': reason}))


@app.route('/api/admin/logout', methods=['POST'])
def admin_logout():
    """退出登录，清除Session"""
    username = session.get('admin_username', 'unknown')
    client_ip = request.remote_addr
    admin_logger.info(f"管理员退出登录 | 用户名:{username} | IP:{client_ip}")
    logout_admin_session(username)
    session.clear()
    return jsonify({'success': True})


def split_manager_info(info):
    """Keep the notes written by build_user_attributes separate from legacy plain manager names."""
    if info.startswith('备注：'):
        return '', info
    leader, separator, notes = info.partition('；备注：')
    return leader.removeprefix('直属领导：').strip(), ('备注：' + notes if separator else '')


def precreated_user_filter(account, guid):
    # A profile link must not resolve to a replacement account with the same login.
    if not is_valid_employee_id(account) or not isinstance(guid, str):
        return None
    try:
        raw = uuid.UUID(guid).bytes_le
    except ValueError:
        return None
    return (f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={ldap_escape(account)})'
            f'(objectGUID={ldap3.utils.conv.escape_bytes(raw)}))')


def employee_profile_row(entry):
    account = get_entry_text(entry, 'sAMAccountName').strip()
    name = get_entry_text(entry, 'description').strip()
    department = get_entry_text(entry, 'department').strip()
    email = get_entry_text(entry, 'mail').strip()
    manager, _ = split_manager_info(get_entry_text(entry, 'info'))
    if not manager:
        manager_dn = get_entry_text(entry, 'manager')
        manager = manager_dn.partition(',')[0].partition('=')[2] or manager_dn
    placeholder = name in ('待分配', '预建待分配')
    if placeholder or name == '未填写' or name.casefold() == account.casefold():
        name = ''
    fields = dict(name=name, department=department, email=email, manager=manager)
    missing = [key for key, value in fields.items() if not value or value == '未填写']
    if email and 'email' not in missing and not is_valid_email(email):
        missing.append('email')
    unassigned = (placeholder and not any(fields.values()) and not login_status_from_ad(entry)[0])
    return dict(account=account, **fields, missing=missing, unassigned=unassigned)


PROFILE_ATTRS = ['sAMAccountName', 'description', 'department', 'mail', 'manager', 'info',
                 'logonCount', 'lastLogonTimestamp', 'lastLogon', 'objectGUID', 'userAccountControl',
                 'adminCount', 'isCriticalSystemObject']


def employee_entries(conn, base, account=None):
    account_filter = ldap_escape(account) if account else '*'
    query = f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={account_filter}))'
    cookie = None
    while True:
        conn.search(base, query, search_scope=ldap3.SUBTREE, attributes=PROFILE_ATTRS,
                    paged_size=None if account else 500, paged_cookie=cookie)
        if conn.result.get('result') != 0:
            raise LDAPException('Incomplete employee search')
        yield from conn.entries
        cookie = conn.result.get('controls', {}).get('1.2.840.113556.1.4.319', {}).get('value', {}).get('cookie')
        if not cookie or account:
            return


def profile_snapshot(entry):
    row = employee_profile_row(entry)
    uac = get_entry_text(entry, 'userAccountControl')
    row['blocked'] = ''
    if row['unassigned']:
        row['blocked'] = '待分配账号'
    elif (not uac.isdigit() or int(uac) & 2 or get_entry_text(entry, 'adminCount') == '1'
          or get_entry_text(entry, 'isCriticalSystemObject').upper() == 'TRUE'):
        row['blocked'] = '禁用、受保护或状态不明'
    try:
        guid = recycle.object_id(entry)
    except recycle.RecycleError:
        row['blocked'] = '无法确认对象 GUID'
        guid = ''
    # Match the object and editable attributes, not unrelated changes such as logon counters.
    attrs = [get_entry_text(entry, key) for key in ('description', 'department', 'mail', 'info', 'manager')]
    snapshot = [guid, entry.entry_dn, row['account'], uac, attrs]
    row['revision'] = hashlib.sha256(json.dumps(snapshot).encode()).hexdigest()
    return row


@app.get('/api/admin/ad-users/profile-check')
@limiter.limit('60 per minute')
@admin_required
@permission_required('view_user')
@permission_required('edit_user')
def check_employee_profiles():
    base = runtime().get('AD_USER_OU')
    if not base:
        return precreate_response(dict(success=False, message='未配置员工 OU'), 503)
    conn = None
    try:
        conn = get_ad_connection()
        rows = [profile_snapshot(entry) for entry in employee_entries(conn, base)]
        for row in rows:
            row.pop('revision')
        rows.sort(key=lambda r: (r['unassigned'], -len(r['missing']), r['account'].casefold()))
        csrf = session.setdefault('profile_csrf', secrets.token_urlsafe(32)) if is_super_admin_user() else ''
        return precreate_response(dict(success=True, rows=rows, csrf=csrf))
    except (LDAPException, OSError, ValueError) as exc:
        app.logger.error('员工信息检查失败：%s', type(exc).__name__)
        return precreate_response(dict(success=False, message='员工信息读取失败，请检查 AD 连接'), 503)
    finally:
        if conn is not None:
            conn.unbind()


def apply_profile_fields(conn, base, account, revision, fields, log_id):
    entries = list(employee_entries(conn, base, account))
    if len(entries) != 1:
        return 'skipped', '账号不存在或不唯一'
    entry = entries[0]
    current = profile_snapshot(entry)
    if current['blocked'] or current['revision'] != revision:
        return 'skipped', '账号或资料已变化，请重新预览'
    if 'email' in fields:
        conn.search(runtime()['AD_BASE_DN'], f"(mail={ldap_escape(fields['email'])})",
                    search_scope=ldap3.SUBTREE, attributes=['objectGUID'])
        if conn.result.get('result') != 0 or conn.entries:
            return 'skipped', '邮箱已被占用或无法核实'
    changes = {}
    expected = {}
    for key, value in fields.items():
        attr = {'name':'description', 'manager':'info', 'department':'department', 'email':'mail'}[key]
        old = get_entry_text(entry, attr)
        if key not in current['missing'] or (key == 'email' and old):
            return 'skipped', '目标字段已有资料'
        if key == 'manager':
            _, notes = split_manager_info(old)
            value = f'直属领导：{value}；{notes}' if notes else value
        # Value-specific removal + add is one LDAP Modify. Never replace the whole profile.
        changes[attr] = [(ldap3.MODIFY_DELETE, [old])] if old else []
        changes[attr].append((ldap3.MODIFY_ADD, [value]))
        expected[attr] = value
    ok = conn.modify(entry.entry_dn, changes)
    code = conn.result.get('result')
    if code not in (None, 0):
        return 'failed', f'AD 拒绝写入（LDAP {code}）'
    if ok and code == 0:
        live = list(employee_entries(conn, base, account))
        if (len(live) == 1 and recycle.object_id(live[0]) == recycle.object_id(entry)
                and all(get_entry_text(live[0], attr) == value for attr, value in expected.items())):
            delta = audit.diff(audit.PROFILE, current, fields)
            if delta:
                db.session.add(AdminActionChange(log_id=log_id, items=delta))
            return 'success', '已补全并回读确认'
    return 'unknown', '写入结果待核实，请重新检查'


def audit_profile_apply(conn, base, token, proof):
    _, batch, account, revision, fields = proof
    key = hashlib.sha256(token.encode()).hexdigest()
    detail = f"批次:{batch} | 字段:" + '、'.join(profiles.COLUMNS[k] for k in fields)
    log = AdminActionLog(admin_username=current_admin_username(), target_employee_id=account[:20],
                         action='批量补全员工资料', message='待核实 | ' + detail, ip_address=request.remote_addr)
    db.session.add(log)
    db.session.flush()
    db.session.add(AdProfileImportItem(id=key, log_id=log.id))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return 'skipped', '该行已提交，请查看日志中心'
    try:
        status, message = apply_profile_fields(conn, base, account, revision, fields, log.id)
    except (LDAPException, OSError, recycle.RecycleError):
        status, message = 'unknown', '连接或回读异常，请核实结果'
    log.message = message + ' | ' + detail
    db.session.commit()
    admin_logger.warning('批量补全员工资料 | 操作人:%s | 工号:%s | %s', log.admin_username, account, log.message)
    return status, message


@app.get('/api/admin/ad-users/profile-import/template')
@app.post('/api/admin/ad-users/profile-import/preview')
@app.post('/api/admin/ad-users/profile-import/apply')
@limiter.limit('150 per minute')
@admin_required
@permission_required('view_user')
@permission_required('edit_user')
def employee_profile_import():
    if not is_super_admin_user():
        return precreate_response(dict(success=False, message='仅超级管理员可以批量补全'), 403)
    base = runtime().get('AD_USER_OU')
    if not base:
        return precreate_response(dict(success=False, message='未配置员工 OU'), 503)
    action = request.path.rsplit('/', 1)[-1]
    csrf = session.get('profile_csrf', '')
    if request.method == 'POST':
        if not csrf or not secrets.compare_digest(csrf.encode(), request.headers.get('X-CSRF-Token', '').encode()):
            return precreate_response(dict(success=False, message='页面已失效，请重新检查'), 403)
        if not request.content_length or request.content_length > 1024**2:
            return precreate_response(dict(success=False, message='文件为空或超过 1 MiB'), 413)
    signer = URLSafeTimedSerializer(app.secret_key, salt='ad-employee-profile-import')
    owner = [current_admin_username(), csrf, base]
    conn = None
    try:
        if action == 'apply':
            data = request.get_json(silent=True)
            if (not isinstance(data, dict) or set(data) != {'tokens', 'confirm_text'}
                    or data['confirm_text'] != '确认补全' or not isinstance(data['tokens'], list)
                    or not 1 <= len(data['tokens']) <= 20 or not all(isinstance(t, str) for t in data['tokens'])):
                raise profiles.InvalidSheet('请先预览并确认本次补全')
            proofs = [signer.loads(token, max_age=900) for token in data['tokens']]
            if any(item[0] != owner or item[1] != proofs[0][1] for item in proofs):
                raise profiles.InvalidSheet('操作人、批次或员工 OU 不一致')
            conn = get_ad_connection()
            results = []
            for token, proof in zip(data['tokens'], proofs):
                db.session.rollback()
                if not is_super_admin_user() or not has_permission('edit_user'):
                    return precreate_response(dict(success=False, message='管理员权限已变化，已停止'), 403)
                status, reason = audit_profile_apply(conn, base, token, proof)
                results.append(dict(account=proof[2], status=status, reason=reason))
                if status == 'unknown':
                    break
            return precreate_response(dict(success=True, results=results))
        if action == 'preview':
            records = (profiles.read_form(request.get_json(silent=True)) if request.is_json
                       else profiles.read_excel(request.get_data(cache=False)))
        conn = get_ad_connection()
        directory = {}
        for entry in employee_entries(conn, base):
            row = profile_snapshot(entry)
            key = row['account'].casefold()
            if key in directory:
                row['blocked'] = '目录工号不唯一'
            directory[key] = row
        if action == 'template':
            rows = [r for r in directory.values() if r['missing'] and not r['blocked']]
            rows.sort(key=lambda r: r['account'].casefold())
            return Response(profiles.workbook(rows),
                mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                headers={'Cache-Control':'no-store', 'Content-Disposition':'attachment; filename=employee-profiles.xlsx'})
        batch = uuid.uuid4().hex[:16]
        rows = list(profiles.plan(records, directory, is_valid_ad_account_name, is_valid_email))
        for row in rows:
            if row['status'] == 'ready':
                original = directory[row['account'].casefold()]
                row['token'] = signer.dumps([owner, batch, original['account'], original['revision'], row['changes']])
        return precreate_response(dict(success=True, rows=rows, batch=batch))
    except profiles.InvalidSheet as exc:
        return precreate_response(dict(success=False, message=str(exc)), 400)
    except BadSignature:
        return precreate_response(dict(success=False, message='预览已过期或无效，请重新预览'), 409)
    except (LDAPException, OSError, SQLAlchemyError, ValueError) as exc:
        db.session.rollback()
        app.logger.error('员工批量补全异常：%s', type(exc).__name__)
        message = '任务中断，请先核对日志中心' if action == 'apply' else '读取员工信息失败，请检查目录连接'
        return precreate_response(dict(success=False, message=message), 503)
    finally:
        if conn is not None:
            conn.unbind()


@app.route('/api/admin/search', methods=['POST'])
@admin_required
@permission_required('view_user')
def admin_search():
    """
    搜索AD用户
    输入工号或姓名/描述，返回姓名、部门、邮箱、账号状态
    未登录直接拒绝
    """
    data = request.get_json()
    query = (data.get('employee_id') or data.get('query') or '').strip()
    client_ip = request.remote_addr

    if not query:
        return jsonify({'success': False, 'message': '请输入工号或姓名'})

    is_account_search = is_valid_ad_account_name(query)
    employee_id = query.lower() if is_account_search else ''
    if not is_account_search and len(query) < 2:
        return jsonify({'success': False, 'message': '姓名查询至少输入 2 个字；工号请填写完整格式'})
    safe_query = ldap_escape(query)
    if 'object_guid' in data:
        search_filter = precreated_user_filter(employee_id, data['object_guid'])
        if not search_filter:
            return jsonify({'success': False, 'message': '预建账号链接无效，请重新检测'}), 400
    elif is_account_search and data.get('exact_account') is True:
        search_filter = f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={safe_query}))'
    elif is_account_search:
        search_filter = (
            f'(&(objectCategory=person)(objectClass=user)'
            f'(|(sAMAccountName={ldap_escape(employee_id)})(displayName={ldap_escape(query)})))'
        )
    else:
        rule = computer_rule()
        prefix = ldap_escape(rule['prefix']) if rule['mode'] == 'number' else ''
        search_filter = (
            f'(&(objectCategory=person)(objectClass=user)'
            f'(sAMAccountName={prefix}*)(description=*{safe_query}*))'
        )

    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=search_filter,
            search_scope=ldap3.SUBTREE,
            attributes=[
                'sAMAccountName', 'description', 'department', 'mail',
                'userAccountControl', 'distinguishedName', 'badPwdCount',
                'lockoutTime', 'logonCount', 'lastLogon', 'lastLogonTimestamp', 'pwdLastSet',
                'whenCreated', 'whenChanged', 'userPrincipalName', 'displayName', 'manager',
                'info', 'accountExpires', 'msDS-UserPasswordExpiryTimeComputed'
            ]
        )

        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': f'未找到 {query} 对应的用户'})

        if not is_account_search and len(conn.entries) > 1:
            matches = []
            for item in conn.entries[:20]:
                matches.append({
                    'employee_id': get_entry_text(item, 'sAMAccountName'),
                    'full_name': get_entry_text(item, 'description', '未填写'),
                    'department': get_entry_text(item, 'department', '未填写'),
                    'email': get_entry_text(item, 'mail', '未绑定')
                })
            conn.unbind()
            return jsonify({'success': True, 'matches': matches, 'message': '找到多个匹配用户，请选择一个'})

        entry = conn.entries[0]
        employee_id = get_entry_text(entry, 'sAMAccountName').lower()
        # userAccountControl: 512=正常启用, 514=已禁用
        uac = int(str(entry.userAccountControl)) if entry.userAccountControl else 512
        is_disabled = bool(uac & 2)  # 第2位为1表示禁用
        is_locked_by_ad = is_ad_lockout_value(getattr(entry, 'lockoutTime', None))
        lock_count = int(get_entry_text(entry, 'badPwdCount', '0') or 0)
        has_logged, login_count, last_logon_dt, last_logon = login_status_from_ad(entry)

        latest_lock = AdminActionLog.query.filter_by(
            target_employee_id=employee_id,
            action='锁定账号'
        ).order_by(AdminActionLog.created_at.desc()).first()
        latest_disable = latest_action_for_target(employee_id, ['禁用账号', '启用账号'])
        latest_security = latest_action_for_target(employee_id, ['锁定账号', '解锁账号', '禁用账号', '启用账号'])

        if is_disabled and is_locked_by_ad:
            status = '已禁用 + 已锁定'
            lock_reason = latest_lock.message if latest_lock else '账号已禁用且处于锁定状态'
        elif is_disabled and latest_security and latest_security.action == '锁定账号':
            status = '管理员锁定'
            lock_reason = latest_security.message or '管理员手动锁定'
        elif is_disabled:
            status = '已禁用'
            lock_reason = latest_disable.message if latest_disable and latest_disable.action == '禁用账号' else '账号被管理员禁用'
        elif is_locked_by_ad:
            status = '已锁定'
            lock_reason = latest_lock.message if latest_lock else '密码错误次数过多导致AD锁定'
        else:
            status = '正常启用'
            lock_reason = '未锁定'

        password_change_count = RegisterLog.query.filter(
            RegisterLog.employee_id == employee_id,
            RegisterLog.status.in_(['reset_success', 'admin_reset_success', 'change_success'])
        ).count()

        manager_text, _ = split_manager_info(get_entry_text(entry, 'info'))
        manager_dn = get_entry_text(entry, 'manager')
        manager_name = manager_text or (manager_dn.split(',')[0].replace('CN=', '', 1) if manager_dn else '')
        manager_account = ''
        if manager_dn and not manager_text:
            try:
                conn.search(
                    search_base=manager_dn,
                    search_filter='(objectClass=*)',
                    search_scope=ldap3.BASE,
                    attributes=['sAMAccountName', 'description', 'displayName']
                )
                if conn.entries:
                    manager_entry = conn.entries[0]
                    manager_display = get_entry_text(manager_entry, 'description') or get_entry_text(manager_entry, 'displayName') or get_entry_text(manager_entry, 'sAMAccountName')
                    manager_account = get_entry_text(manager_entry, 'sAMAccountName')
                    manager_name = manager_display
            except Exception:
                pass
        pwd_last_set_dt = ad_filetime_to_datetime(getattr(entry, 'pwdLastSet', None))
        password_never_expires = bool(uac & 65536)
        user_dn = get_entry_text(entry, 'distinguishedName')
        can_change_password = can_change_password_from_ad_acl(conn, user_dn)
        if can_change_password is None:
            can_change_password = can_change_password_from_net_user(employee_id)
        must_change_password = get_entry_text(entry, 'pwdLastSet', '') in ('0', 'None', '')
        password_expire_at = '未知'
        password_days_left = '未知'
        if must_change_password:
            password_expire_at = '下次登录必须改密'
            password_days_left = '0天'
        elif password_never_expires:
            password_expire_at = '永不过期'
            password_days_left = '永不过期'
        elif pwd_last_set_dt:
            max_age_days = get_effective_password_max_age_days(conn)
            expire_dt = get_user_password_expiry_datetime(entry, max_age_days)
            if expire_dt:
                password_expire_at = expire_dt.strftime('%Y-%m-%d %H:%M:%S')
                password_days_left = f'{(expire_dt.date() - local_now().date()).days}天'
            else:
                password_expire_at = '未读取到AD到期时间'
                password_days_left = '未知'

        user_info = {
            'employee_id': get_entry_text(entry, 'displayName') or get_entry_text(entry, 'sAMAccountName'),
            'account_name': get_entry_text(entry, 'sAMAccountName'),
            'full_name':   get_entry_text(entry, 'description', '未填写'),
            'department':  get_entry_text(entry, 'department', '未填写'),
            'email':       get_entry_text(entry, 'mail', '未绑定'),
            'manager':     manager_name or '未填写',
            'manager_account': manager_account,
            'status':      status,
            'is_disabled': is_disabled,
            'is_locked':   is_locked_by_ad or is_disabled,
            'lock_count':  lock_count,
            'lock_reason': lock_reason,
            'login_count': login_count,
            'login_status': '已登录' if has_logged else '未登录',
            'password_change_count': password_change_count,
            'last_logon':  last_logon,
            'password_expire_at': password_expire_at,
            'password_days_left': password_days_left,
            'can_change_password': '未知' if can_change_password is None else ('是' if can_change_password else '否'),
            'password_never_expires': password_never_expires,
            'account_created_at': ad_datetime_to_str(getattr(entry, 'whenCreated', None)) or '未知',
            'last_security_action': {
                'action': latest_security.action if latest_security else '',
                'operator': latest_security.admin_username if latest_security else '',
                'message': latest_security.message if latest_security else '',
                'created_at': fmt_local_dt(latest_security.created_at) if latest_security else ''
            },
            'password_last_set': ad_filetime_to_str(getattr(entry, 'pwdLastSet', None)) or '未知',
            'dn':          user_dn,
            'raw_attributes': {
                'sAMAccountName': get_entry_text(entry, 'sAMAccountName'),
                'userPrincipalName': get_entry_text(entry, 'userPrincipalName'),
                'displayName': get_entry_text(entry, 'displayName'),
                'description': get_entry_text(entry, 'description'),
                'department': get_entry_text(entry, 'department'),
                'mail': get_entry_text(entry, 'mail'),
                'manager': manager_text or manager_dn,
                'userAccountControl': str(uac),
                'badPwdCount': str(lock_count),
                'lockoutTime': get_entry_text(entry, 'lockoutTime', '0'),
                'logonCount': str(login_count),
                'lastLogon': get_entry_text(entry, 'lastLogon', ''),
                'lastLogonTimestamp': get_entry_text(entry, 'lastLogonTimestamp', ''),
                'pwdLastSet': get_entry_text(entry, 'pwdLastSet', ''),
                'accountExpires': get_entry_text(entry, 'accountExpires', ''),
                'whenCreated': get_entry_text(entry, 'whenCreated', ''),
                'whenChanged': get_entry_text(entry, 'whenChanged', ''),
                'distinguishedName': get_entry_text(entry, 'distinguishedName')
            }
        }
        related_computers = get_related_computers(conn, get_entry_text(entry, 'sAMAccountName'))
        user_info['computers'] = related_computers
        conn.unbind()
        user_info['panorama'] = account_panorama(employee_id)

        admin_logger.info(f"搜索用户 | 关键字:{query} | 工号:{employee_id} | IP:{client_ip}")
        return jsonify({'success': True, 'user': user_info})

    except Exception as e:
        app.logger.error(f"管理员搜索AD失败: {e}")
        return jsonify({'success': False, 'message': '连接AD失败，请联系IT'})


def precreate_response(payload, status=200):
    response = jsonify(payload)
    response.status_code = status
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response


def precreate_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return precreate_response({'success': False, 'message': '未登录，请重新登录'}, 401)
        try:
            user = current_admin_user()
            if not user or user.role != 'super_admin':
                return precreate_response({'success': False, 'message': '只有超级管理员可以预建账号'}, 403)
            touch_admin_session()
            if request.method != 'GET':
                token = request.headers.get('X-CSRF-Token', '')
                expected = session.get('ad_precreate_csrf', '')
                if not expected or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token) or not secrets.compare_digest(token, expected):
                    raise PrecreateError('页面校验已失效，请重新进入批量预建页面', 403)
                if not request.is_json or (request.content_length or 0) > 32768:
                    raise PrecreateError('请求格式或大小不正确')
            return fn(*args, **kwargs)
        except PrecreateError as error:
            db.session.rollback()
            return precreate_response({'success': False, 'message': str(error)}, error.status)
        except (IntegrityError, OperationalError):
            db.session.rollback()
            return precreate_response({'success': False, 'message': '记录保存暂未完成，请刷新批次核对结果后再继续'}, 503)
        except Exception as error:
            db.session.rollback()
            app.logger.error('预建账号操作失败，异常类型:%s', type(error).__name__)
            return precreate_response({'success': False, 'message': '操作结果未确认，请刷新批次核对结果'}, 500)
    return wrapped


def precreate_password(data=None):
    if data is not None:
        password = data.get('password') if isinstance(data, dict) else None
    else:
        password = runtime()['AD_PRECREATE_DEFAULT_PASSWORD']
    valid = isinstance(password, str) and 0 < len(password) <= 256
    valid, message = validate_password(password) if valid else (False, '请填写 1 至 256 位的本批次初始密码')
    if not valid:
        if data is not None:
            raise PrecreateError(message)
        raise PrecreateError('请先在服务器私有配置中设置符合密码规则的 AD_PRECREATE_DEFAULT_PASSWORD', 503)
    return password


def precreate_password_mac(password):
    return hmac.new(str(app.secret_key).encode(), ('ad-precreate:' + password).encode(), hashlib.sha256).hexdigest()


def precreate_signer():
    return URLSafeTimedSerializer(app.secret_key, salt='ad-precreate-preview')


def precreate_audit(action, target, message):
    db.session.add(AdminActionLog(admin_username=current_admin_username(), action=action,
        target_employee_id=target, message=message, ip_address=request.remote_addr))


def precreate_batch_data(batch, include_items=True):
    items = [{'employee_id': row.employee_id, 'status': row.status, 'message': row.message,
              'finished_at': fmt_local_dt(row.finished_at) if row.finished_at else ''} for row in batch.items]
    counts = {key: 0 for key in ('pending', 'processing', 'created', 'skipped', 'failed', 'unknown')}
    counts.update(Counter(row['status'] for row in items))
    result = {'id': batch.id, 'spec': json.loads(batch.spec), 'created_by': batch.created_by,
              'created_at': fmt_local_dt(batch.created_at), 'counts': counts}
    if include_items:
        result['items'] = items
    return result


def get_precreate_batch(batch_id):
    batch = db.session.get(AdPrecreateBatch, batch_id)
    if not batch:
        raise PrecreateError('批次不存在', 404)
    return batch


def check_precreate_batch(batch, data=None):
    spec = json.loads(batch.spec)
    if (spec['ou'] != runtime().get('AD_USER_OU') or
            spec.get('upn_suffix', 'wfq.com').lower() != upn_suffix().lower() or
            not all(is_valid_employee_id(name) for name in account_ids(spec))):
        raise PrecreateError('创建 OU 配置已变化，此批次已暂停，请核对后重新预览', 409)
    custom = spec.get('password_source') == 'input' or (isinstance(data, dict) and 'password' in data)
    password = precreate_password(data if isinstance(data, dict) else {}) if custom else precreate_password()
    if not secrets.compare_digest(batch.password_mac, precreate_password_mac(password)):
        raise PrecreateError('密码与本批次预览时不一致，已暂停；续跑请输入该批次原密码，新密码请重新预览建立新批次', 409)
    return spec, password


@app.route('/api/admin/ad-precreate/config', methods=['GET'])
@limiter.exempt
@precreate_required
def ad_precreate_config():
    session.setdefault('ad_precreate_csrf', secrets.token_urlsafe(32))
    try:
        precreate_password()
        password_ready = True
    except PrecreateError:
        password_ready = False
    return precreate_response({'success': True, 'ou': runtime().get('AD_USER_OU', ''),
        'password_ready': password_ready, 'password_input': True, 'csrf_token': session['ad_precreate_csrf']})


@app.route('/api/admin/ad-precreate/password', methods=['POST'])
@limiter.limit('10 per minute')
@precreate_required
def ad_precreate_password():
    password = precreate_password()
    precreate_audit('查看预建初始密码', 'SYSTEM', '查看统一初始密码；未记录密码内容')
    db.session.commit()
    return precreate_response({'success': True, 'password': password})


@app.route('/api/admin/ad-precreate/preview', methods=['POST'])
@limiter.limit('10 per minute')
@precreate_required
def ad_precreate_preview():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise PrecreateError('请求格式不正确')
    spec = validate_spec({key: value for key, value in data.items() if key != 'password'}, **employee_rule())
    spec['upn_suffix'] = upn_suffix()
    custom = 'password' in data or 'prefix' in spec
    password = precreate_password(data) if custom else precreate_password()
    if custom:
        spec['password_source'] = 'input'
    ou = runtime().get('AD_USER_OU')
    if not isinstance(ou, str) or not ou.strip():
        raise PrecreateError('未配置单个创建使用的 AD_USER_OU', 503)
    spec['ou'] = ou
    ids = account_ids(spec)
    with PrecreateDirectory(runtime(), ou) as directory:
        existing = directory.lookup(ids)
    rows = [{'employee_id': value, 'status': 'skipped' if value in existing else 'pending',
             'message': '账号已存在，将跳过且不修改' if value in existing else '可创建'} for value in ids]
    token = precreate_signer().dumps({'spec': spec, 'password_mac': precreate_password_mac(password),
                                    'operator': current_admin_username()})
    return precreate_response({'success': True, 'spec': spec, 'items': rows, 'preview_token': token})


@app.route('/api/admin/ad-precreate/batches', methods=['GET', 'POST'])
@limiter.exempt
@precreate_required
def ad_precreate_batches():
    if request.method == 'GET':
        batches = AdPrecreateBatch.query.order_by(AdPrecreateBatch.created_at.desc()).limit(20).all()
        return precreate_response({'success': True, 'batches': [precreate_batch_data(row, False) for row in batches]})
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get('confirm_text') != 'YES':
        raise PrecreateError('请先预览并确认创建')
    key = data.get('request_key')
    try:
        if not isinstance(key, str) or str(uuid.UUID(key)) != key:
            raise ValueError()
        payload = precreate_signer().loads(data.get('preview_token', ''))
    except (ValueError, TypeError, BadSignature):
        raise PrecreateError('批次请求或预览凭据无效') from None
    if payload.get('operator') != current_admin_username():
        raise PrecreateError('预览不属于当前操作人', 403)
    spec = payload['spec']
    if spec['enabled'] and data.get('confirm_enabled') is not True:
        raise PrecreateError('请确认统一密码且不要求首次改密的账号将立即启用')
    serialized = json.dumps(spec, sort_keys=True, ensure_ascii=False)
    existing = AdPrecreateBatch.query.filter_by(request_key=key).first()
    if existing:
        if existing.created_by != current_admin_username() or existing.spec != serialized or existing.password_mac != payload['password_mac']:
            raise PrecreateError('相同请求标识不能用于不同批次', 409)
        check_precreate_batch(existing, data)
        return precreate_response({'success': True, 'batch': precreate_batch_data(existing)})
    try:
        precreate_signer().loads(data.get('preview_token', ''), max_age=600)
    except SignatureExpired:
        raise PrecreateError('预览已过期，请重新预览', 409) from None
    batch = AdPrecreateBatch(id=str(uuid.uuid4()), request_key=key, spec=serialized,
        password_mac=payload['password_mac'], created_by=current_admin_username())
    check_precreate_batch(batch, data)
    db.session.add(batch)
    batch.items = [AdPrecreateItem(employee_id=value) for value in account_ids(spec)]
    precreate_audit('建立预建批次', batch.id, f"{account_ids(spec)[0]} 至 {account_ids(spec)[-1]}；启用:{spec['enabled']}；不要求首次改密")
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = AdPrecreateBatch.query.filter_by(request_key=key).first()
        if not existing or existing.spec != serialized or existing.created_by != current_admin_username() or existing.password_mac != payload['password_mac']:
            raise PrecreateError('批次请求冲突，请刷新核对', 409) from None
        batch = existing
    return precreate_response({'success': True, 'batch': precreate_batch_data(batch)})


@app.route('/api/admin/ad-precreate/batches/<batch_id>', methods=['GET'])
@limiter.exempt
@precreate_required
def ad_precreate_batch(batch_id):
    return precreate_response({'success': True, 'batch': precreate_batch_data(get_precreate_batch(batch_id))})


@app.route('/api/admin/ad-precreate/batches/<batch_id>/retry', methods=['POST'])
@limiter.exempt
@precreate_required
def ad_precreate_retry(batch_id):
    batch = get_precreate_batch(batch_id)
    check_precreate_batch(batch, request.get_json(silent=True))
    AdPrecreateItem.query.filter_by(batch_id=batch.id).filter(
        AdPrecreateItem.status.in_(['failed', 'unknown'])).update(
            {'status': 'pending', 'message': '待核对并重试', 'attempt_token': None,
             'started_at': None, 'finished_at': None}, synchronize_session=False)
    precreate_audit('重试预建批次', batch.id, '仅重试未确认或失败项，先查询 AD，不修改已有账号')
    db.session.commit()
    db.session.expire_all()
    return precreate_response({'success': True, 'batch': precreate_batch_data(batch)})


def precreate_account_result(account, item, spec, marker):
    expected_dn = f"cn={item.employee_id},{spec['ou']}"
    if account.info != '备注：' + marker:
        return 'skipped', '账号已存在，未修改资料、密码或启用状态'
    if account.dn.casefold() != expected_dn.casefold() or not account.guid or account.enabled != spec['enabled']:
        return 'unknown', '已发现本批次账号，但位置或启用状态不符，请人工核对'
    if item.object_guid and item.object_guid != account.guid:
        return 'unknown', '账号标识已变化，请人工核对'
    return 'created', '已创建并回读确认；' + ('已启用' if spec['enabled'] else '已禁用，待发放时启用')


@app.route('/api/admin/ad-precreate/batches/<batch_id>/step', methods=['POST'])
@limiter.exempt
@precreate_required
def ad_precreate_step(batch_id):
    batch = get_precreate_batch(batch_id)
    spec, password = check_precreate_batch(batch, request.get_json(silent=True))
    cutoff = datetime.utcnow() - timedelta(seconds=180)
    item = next((row for row in batch.items if row.status == 'pending' or
        (row.status == 'processing' and row.started_at and row.started_at < cutoff)), None)
    if not item:
        return precreate_response({'success': True, 'batch': precreate_batch_data(batch),
                                  'waiting': any(row.status == 'processing' for row in batch.items)})
    token = uuid.uuid4().hex
    query = AdPrecreateItem.query.filter_by(id=item.id, status=item.status)
    if item.status == 'processing':
        query = query.filter(AdPrecreateItem.started_at == item.started_at)
    claimed = query.update({'status': 'processing', 'attempt_token': token, 'started_at': datetime.utcnow(),
                            'message': '正在核对和创建'}, synchronize_session=False)
    db.session.commit()
    if claimed != 1:
        db.session.expire_all()
        return precreate_response({'success': True, 'batch': precreate_batch_data(batch), 'waiting': True})
    identity = f'{batch.id}/{item.employee_id}'
    signature = hmac.new(str(app.secret_key).encode(), ('ad-precreate-owner:' + identity).encode(), hashlib.sha256).hexdigest()
    marker = f'预建批次:{identity}:{signature}'
    wrote = False
    account = None
    try:
        with PrecreateDirectory(runtime(), spec['ou']) as directory:
            account = directory.lookup([item.employee_id]).get(item.employee_id)
            if not account:
                wrote = True
                rejection = None
                added = None
                try:
                    added = directory.create(item.employee_id, password, spec['full_name'], spec['enabled'], marker)
                except PrecreateError as error:
                    rejection = error
                account = directory.lookup([item.employee_id]).get(item.employee_id)
                if not account:
                    if rejection:
                        raise rejection
                    if added is False:
                        raise PrecreateError('目标 OU 存在同名对象，未修改；请核对 CN 和登录名')
                    raise PrecreateError('创建请求后未查到账号，请先核对 AD', 503)
            status, message = precreate_account_result(account, item, spec, marker)
    except PrecreateError as error:
        status = 'unknown' if wrote and error.status != 400 else 'failed'
        message = str(error)
    finished = AdPrecreateItem.query.filter_by(id=item.id, attempt_token=token, status='processing').update(
        {'status': status, 'message': message, 'finished_at': datetime.utcnow(),
         'object_guid': account.guid if account and status == 'created' else item.object_guid}, synchronize_session=False)
    if finished:
        precreate_audit('批量预建账号', item.employee_id, f'批次:{batch.id}；{message}')
    db.session.commit()
    db.session.expire_all()
    return precreate_response({'success': True, 'batch': precreate_batch_data(batch), 'waiting': False})


def bulk_delete_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return precreate_response({'success': False, 'message': '未登录，请重新登录'}, 401)
        try:
            user = current_admin_user()
            if not user or user.role != 'super_admin' or not has_permission('delete_user'):
                return precreate_response({'success': False, 'message': '只有超级管理员可以批量删除用户'}, 403)
            touch_admin_session()
            if request.method != 'GET':
                if get_setting('allow_delete_user', 'true') != 'true':
                    raise PrecreateError('系统设置已关闭删除 AD 用户功能', 403)
                expected = session.get('ad_bulk_delete_csrf', '')
                token = request.headers.get('X-CSRF-Token', '')
                if not expected or not secrets.compare_digest(expected, token):
                    raise PrecreateError('页面校验已失效，请重新进入批量删除页面', 403)
                if not request.is_json or (request.content_length or 0) > 262144:
                    raise PrecreateError('请求格式或大小不正确')
            return fn(*args, **kwargs)
        except PrecreateError as error:
            db.session.rollback()
            return precreate_response({'success': False, 'message': str(error)}, error.status)
        except (IntegrityError, OperationalError):
            db.session.rollback()
            return precreate_response({'success': False, 'message': '批次记录暂未保存完成，请查看历史批次核对；不要重复删除'}, 503)
        except Exception as error:
            db.session.rollback()
            app.logger.error('批量删除异常，类型:%s', type(error).__name__)
            return precreate_response({'success': False, 'message': '操作结果未确认，已暂停，请查看批次核对'}, 500)
    return wrapped


def bulk_delete_directory(host=None):
    return BulkDeleteDirectory(runtime(), host=host or runtime()['GPO_LDAP_SERVER'] or None,
                               ca_file=runtime()['GPO_LDAP_CA_CERTS_FILE'] or None)


def bulk_delete_protected_names():
    bind = str(runtime().get('AD_BIND_USER', '')).lower()
    return {current_admin_username().lower(), bind, bind.rsplit('\\', 1)[-1].split('@', 1)[0]}


def bulk_delete_sources():
    result = []
    for batch in AdPrecreateBatch.query.order_by(AdPrecreateBatch.created_at.desc()).all():
        spec = json.loads(batch.spec)
        if spec.get('ou') != runtime().get('AD_USER_OU'):
            continue
        names = account_ids(spec)
        result.append({'id': batch.id, 'range': f'{names[0]} 至 {names[-1]}', 'created_by': batch.created_by,
                       'created_at': fmt_local_dt(batch.created_at)})
    return result


def bulk_delete_activity(names):
    reasons = {}
    for field, reason in ((ComputerCheckin.username, '有计算机登录上报'),
                          (EmployeeAccountProvision.employee_id, '有员工工号发放记录'),
                          (RegisterLog.employee_id, '有注册或密码操作记录'),
                          (AdminUser.username, '关联后台管理员')):
        for name, in db.session.query(field).filter(db.func.lower(field).in_(names)).distinct():
            reasons[name.lower()] = reason
    actions = AdminActionLog.query.filter(db.func.lower(AdminActionLog.target_employee_id).in_(names),
        AdminActionLog.action.notin_(['批量预建账号', '批量删除前复查', '批量删除用户']))
    for name, in actions.with_entities(AdminActionLog.target_employee_id).distinct():
        reasons[name.lower()] = '有其他账号管理操作记录'
    delivery = account_notice_models[2]
    notices = db.session.query(delivery.snapshot).filter(delivery.mode == 'employee')
    if len(names) == 1:
        notices = notices.filter(db.func.lower(delivery.snapshot).contains(next(iter(names))))
    for raw, in notices:
        notice = json.loads(raw)
        for field in ('employee_id', 'account'):
            name = (notice.get(field) or '').strip().lower().rsplit('\\', 1)[-1].split('@', 1)[0]
            if name in names:
                reasons[name] = '有账号通知发放记录'
    return reasons


def bulk_delete_origin(batch_id):
    batch = db.session.get(AdPrecreateBatch, batch_id) if isinstance(batch_id, str) and batch_id else None
    if not batch:
        raise PrecreateError('请先选择预建批次')
    spec = json.loads(batch.spec)
    if not spec.get('ou') or spec['ou'] != runtime()['AD_USER_OU']:
        raise PrecreateError('预建批次的员工 OU 已变化，请重新核对', 409)
    if any(item.status in ('pending', 'processing') for item in batch.items):
        raise PrecreateError('此批次仍有待创建账号，请先完成预建', 409)
    return batch, spec


def bulk_delete_unissued(directory, account, peers, item, origin, activity):
    name = account['employee_id']
    if (not item or item.status != 'created' or item.employee_id != name or not item.object_guid
            or str(uuid.UUID(item.object_guid)) != account['guid']
            or name not in account_ids(origin) or account['dn'].casefold() != f"cn={name},{origin['ou']}".casefold()):
        return '与原预建记录不一致'
    if len(peers) != len(directory.controllers) or not all(p.get('login_complete') for p in peers):
        raise PrecreateError(f'{name} 的域控登录属性不完整，已暂停删除', 503)
    reason = blocked_reason(account, peers, origin['ou'], bulk_delete_protected_names(),
                            datetime.utcnow(), directory.protected_groups, account_check=is_valid_employee_id)
    if reason:
        return reason
    identity = f'{item.batch_id}/{name}'
    signature = hmac.new(str(app.secret_key).encode(), ('ad-precreate-owner:' + identity).encode(), hashlib.sha256).hexdigest()
    if origin.get('upn_suffix', 'wfq.com').lower() != upn_suffix().lower():
        return '域后缀已变化，保留原批次账号'
    reason = unissued_reason(peers, f'备注：预建批次:{identity}:{signature}', origin)
    if reason:
        return reason
    if name in activity:
        return activity[name]
    return '已关联计算机' if directory.has_computer(account) else ''


def bulk_delete_scan_source(directory, items, origin):
    rows = []
    activity = bulk_delete_activity({item.employee_id for item in items})
    for item in items:
        row = {'employee_id': item.employee_id, 'can_delete': False, 'message': '非本批次成功创建，保留'}
        rows.append(row)
        if item.status != 'created' or not item.object_guid:
            continue
        account, peers = directory.inspect(str(uuid.UUID(item.object_guid)))
        if not account:
            row['message'] = '原账号已不存在'
            continue
        reason = bulk_delete_unissued(directory, account, peers, item, origin, activity)
        row.update({key: account[key] for key in ('guid', 'dn', 'name', 'department', 'created', 'usn', 'uac')})
        row.update(source='precreated', last_logon=max((p['last_logon'] for p in peers if p['last_logon']), default=None),
                   logon_count=sum(p['logon_count'] for p in peers), can_delete=not reason,
                   message=reason or ('预建时已启用，未发现使用记录' if origin['enabled'] else '未发现登录或分配记录'))
    return rows


def bulk_delete_batch_data(batch):
    items = []
    for row in batch.items:
        saved = json.loads(row.snapshot)
        items.append({**saved, 'reason': saved['message'], 'status': row.status,
                      'message': row.message, 'finished_at': fmt_local_dt(row.finished_at)})
    counts = {key: 0 for key in ('pending', 'processing', 'deleted', 'absent', 'skipped', 'failed', 'unknown')}
    counts.update(Counter(row['status'] for row in items))
    return {'id': batch.id, 'spec': json.loads(batch.spec), 'created_by': batch.created_by,
            'created_at': fmt_local_dt(batch.created_at), 'items': items, 'counts': counts}


def get_bulk_delete_batch(batch_id):
    batch = db.session.get(AdBulkDeleteBatch, batch_id)
    if not batch or batch.created_by != current_admin_username():
        raise PrecreateError('批次不存在或不属于当前操作人', 404)
    spec = json.loads(batch.spec)
    if request.method != 'GET' and (spec['ou'] != runtime().get('AD_USER_OU') or spec['base_dn'] != runtime().get('AD_BASE_DN')):
        raise PrecreateError('目标域或 OU 已变化，批次已暂停，请重新筛选', 409)
    return batch


@app.route('/api/admin/ad-bulk-delete/config', methods=['GET'])
@limiter.exempt
@bulk_delete_required
def ad_bulk_delete_config():
    session.setdefault('ad_bulk_delete_csrf', secrets.token_urlsafe(32))
    return precreate_response({'success': True, 'csrf_token': session['ad_bulk_delete_csrf'],
        'precreated_days': PRECREATED_DAYS, 'sources': bulk_delete_sources(),
        'limit': BULK_DELETE_LIMIT, 'ou': runtime().get('AD_USER_OU', ''),
        'enabled': get_setting('allow_delete_user', 'true') == 'true'})


@app.route('/api/admin/ad-bulk-delete/scan', methods=['POST'])
@limiter.limit('5 per minute')
@bulk_delete_required
def ad_bulk_delete_scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {'scope', 'source_id'} or data['scope'] != 'precreated':
        raise PrecreateError('仅支持按预建批次检测')
    return bulk_delete_scan_page(data['source_id'])


@app.route('/api/admin/ad-bulk-delete/scan/next', methods=['POST'])
@limiter.limit('60 per minute')
@bulk_delete_required
def ad_bulk_delete_scan_next():
    data = request.get_json(silent=True)
    try:
        cursor = URLSafeTimedSerializer(app.secret_key, salt='ad-bulk-delete-scan').loads(data['cursor'], max_age=600)
    except (KeyError, TypeError, BadSignature):
        raise PrecreateError('检测已失效，请重新检测', 409) from None
    if cursor['operator'] != current_admin_username():
        raise PrecreateError('检测批次不属于当前操作人', 403)
    return bulk_delete_scan_page(cursor['spec']['source_id'], cursor)


def remaining_precreated_items(batch, names):
    # A login can be reused. Only a confirmed deletion of this exact AD object counts.
    deleted = set()
    history = AdBulkDeleteItem.query.filter(AdBulkDeleteItem.status == 'deleted',
                                            AdBulkDeleteItem.employee_id.in_(names))
    for employee_id, raw in history.with_entities(AdBulkDeleteItem.employee_id, AdBulkDeleteItem.snapshot):
        guid = json.loads(raw).get('guid')
        if guid:
            deleted.add((employee_id, uuid.UUID(guid)))
    return [item for item in batch.items if not item.object_guid
            or (item.employee_id, uuid.UUID(item.object_guid)) not in deleted]


def bulk_delete_scan_page(source_id, cursor=None):
    batch, origin = bulk_delete_origin(source_id)
    names = account_ids(origin)
    if [item.employee_id for item in batch.items] != names:
        raise PrecreateError('预建批次清单不完整，已停止检测', 409)
    remaining = remaining_precreated_items(batch, names)
    pending_names = [item.employee_id for item in remaining]
    if cursor and cursor.get('remaining') != pending_names:
        raise PrecreateError('检测期间删除记录发生变化，请重新检测', 409)
    if not remaining:
        return precreate_response({'success': True, 'items': [], 'checked': 0, 'total': 0})
    offset = cursor['offset'] if cursor else 0
    items = remaining[offset:offset + SCAN_PAGE]
    with bulk_delete_directory() as directory:
        spec = {'scope': 'precreated', 'ou': origin['ou'], 'base_dn': runtime()['AD_BASE_DN'],
                'controllers': directory.controllers, 'write_host': directory.write_host, 'days': PRECREATED_DAYS,
                'source_id': batch.id, 'source_range': f'{names[0]} 至 {names[-1]}'}
        if cursor and cursor['spec'] != spec:
            raise PrecreateError('检测期间域控或批次发生变化，请重新检测', 409)
        rows = bulk_delete_scan_source(directory, items, origin)
    permitted = cursor['items'] if cursor else []
    permitted.extend(row for row in rows if row['can_delete'])
    checked = offset + len(rows)
    payload = {'operator': current_admin_username(), 'spec': spec, 'items': permitted}
    result = {'success': True, 'items': rows, 'checked': checked, 'total': len(remaining)}
    # A continuation token cannot authorize a deletion; only a full scan issues a preview.
    if checked < len(remaining):
        payload['offset'] = checked
        payload['remaining'] = pending_names
        result['cursor'] = URLSafeTimedSerializer(app.secret_key, salt='ad-bulk-delete-scan').dumps(payload)
    else:
        result['preview_token'] = URLSafeTimedSerializer(app.secret_key, salt='ad-bulk-delete-preview').dumps(payload)
    return precreate_response(result)


@app.route('/api/admin/ad-bulk-delete/batches', methods=['GET', 'POST'])
@limiter.exempt
@bulk_delete_required
def ad_bulk_delete_batches():
    if request.method == 'GET':
        batches = AdBulkDeleteBatch.query.filter_by(created_by=current_admin_username()).order_by(AdBulkDeleteBatch.created_at.desc())
        history = []
        for batch in batches:
            summary = bulk_delete_batch_data(batch)
            summary['total'] = len(summary.pop('items'))
            history.append(summary)
        return precreate_response({'success': True, 'batches': history})
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get('confirm_text') != 'YES':
        raise PrecreateError('请预览并输入 YES 确认删除')
    selected = data.get('selected')
    if (not isinstance(selected, list) or not 1 <= len(selected) <= BULK_DELETE_LIMIT or
            any(not isinstance(value, str) for value in selected) or len(set(selected)) != len(selected) or
            type(data.get('confirm_count')) is not int or data['confirm_count'] != len(selected)):
        raise PrecreateError('勾选名单或确认数量不正确')
    try:
        key = data['request_key']
        if not isinstance(key, str) or str(uuid.UUID(key)) != key:
            raise ValueError()
        signer = URLSafeTimedSerializer(app.secret_key, salt='ad-bulk-delete-preview')
        payload = signer.loads(data.get('preview_token', ''))
    except (KeyError, ValueError, TypeError, BadSignature):
        raise PrecreateError('删除预览凭据无效') from None
    if payload['operator'] != current_admin_username():
        raise PrecreateError('预览不属于当前操作人', 403)
    if payload['spec']['scope'] != 'precreated' or not payload['spec'].get('source_id'):
        raise PrecreateError('仅支持清理已核实的预建批次', 409)
    choices = {row['employee_id']: row for row in payload['items']}
    if any(name not in choices for name in selected):
        raise PrecreateError('只能删除预览中允许勾选的账号')
    snapshots = [choices[name] for name in sorted(selected)]
    existing = AdBulkDeleteBatch.query.filter_by(request_key=key).first()
    spec = json.dumps(payload['spec'], sort_keys=True, ensure_ascii=False)
    if existing:
        if (existing.created_by != current_admin_username() or existing.spec != spec or
                [json.loads(row.snapshot) for row in existing.items] != snapshots):
            raise PrecreateError('相同请求标识不能用于不同删除名单', 409)
        return precreate_response({'success': True, 'batch': bulk_delete_batch_data(existing)})
    try:
        signer.loads(data.get('preview_token', ''), max_age=600)
    except SignatureExpired:
        raise PrecreateError('筛选已超过十分钟，请重新筛选并确认', 409) from None
    batch = AdBulkDeleteBatch(id=str(uuid.uuid4()), request_key=key, spec=spec, created_by=current_admin_username())
    batch.items = [AdBulkDeleteItem(employee_id=row['employee_id'], snapshot=json.dumps(row, ensure_ascii=False)) for row in snapshots]
    if payload['spec']['ou'] != runtime().get('AD_USER_OU') or payload['spec']['base_dn'] != runtime().get('AD_BASE_DN'):
        raise PrecreateError('目标域或 OU 已变化，请重新筛选', 409)
    db.session.add(batch)
    source = f"预建批次:{payload['spec']['source_id']}；满{PRECREATED_DAYS}天未发现使用记录"
    precreate_audit('建立批量删除批次', 'BULK_DELETE', f'批次:{batch.id}；数量:{len(snapshots)}；{source}；仅删除用户，计算机保留')
    db.session.commit()
    return precreate_response({'success': True, 'batch': bulk_delete_batch_data(batch)})


@app.route('/api/admin/ad-bulk-delete/batches/<batch_id>', methods=['GET'])
@limiter.exempt
@bulk_delete_required
def ad_bulk_delete_batch(batch_id):
    return precreate_response({'success': True, 'batch': bulk_delete_batch_data(get_bulk_delete_batch(batch_id))})


@app.route('/api/admin/ad-bulk-delete/batches/<batch_id>/export', methods=['GET'])
@bulk_delete_required
def ad_bulk_delete_export(batch_id):
    batch = get_bulk_delete_batch(batch_id)
    return Response(delete_report(bulk_delete_batch_data(batch)),
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="ad-delete-{batch.id}.xlsx"'})


@app.route('/api/admin/ad-bulk-delete/batches/<batch_id>/retry', methods=['POST'])
@limiter.exempt
@bulk_delete_required
def ad_bulk_delete_retry(batch_id):
    batch = get_bulk_delete_batch(batch_id)
    data = request.get_json(silent=True)
    spec = json.loads(batch.spec)
    if spec['scope'] != 'precreated' or not spec.get('source_id'):
        raise PrecreateError('旧版批次仅供查看，请重新检测', 409)
    if not isinstance(data, dict) or data.get('confirm_text') != 'YES':
        raise PrecreateError('请确认核对后重试')
    AdBulkDeleteItem.query.filter_by(batch_id=batch.id).filter(AdBulkDeleteItem.status.in_(['failed', 'unknown'])).update(
        {'status': 'pending', 'message': '待重新核对', 'attempt_token': None, 'started_at': None, 'finished_at': None}, synchronize_session=False)
    precreate_audit('重试批量删除', 'BULK_DELETE', f'批次:{batch.id}；重新复查后才允许删除')
    db.session.commit()
    db.session.expire_all()
    return precreate_response({'success': True, 'batch': bulk_delete_batch_data(batch)})


@app.route('/api/admin/ad-bulk-delete/batches/<batch_id>/step', methods=['POST'])
@limiter.exempt
@bulk_delete_required
def ad_bulk_delete_step(batch_id):
    batch = get_bulk_delete_batch(batch_id)
    spec = json.loads(batch.spec)
    if spec['scope'] != 'precreated' or not spec.get('source_id'):
        raise PrecreateError('旧版批次仅供查看，请重新检测', 409)
    expired = AdBulkDeleteItem.query.filter_by(batch_id=batch.id, status='processing').filter(
        AdBulkDeleteItem.started_at < datetime.utcnow() - timedelta(seconds=180)).all()
    for row in expired:
        row.status, row.message = 'unknown', '上次请求已中断，请人工确认后点击核对重试'
    if expired:
        db.session.commit()
        return precreate_response({'success': True, 'batch': bulk_delete_batch_data(batch), 'waiting': False})
    if any(row.status == 'processing' for row in batch.items):
        return precreate_response({'success': True, 'batch': bulk_delete_batch_data(batch), 'waiting': True})
    if any(row.status in ('failed', 'unknown') for row in batch.items):
        raise PrecreateError('批次有失败或未确认项，请先核对并重试', 409)
    item = next((row for row in batch.items if row.status == 'pending'), None)
    if not item:
        return precreate_response({'success': True, 'batch': bulk_delete_batch_data(batch), 'waiting': False})
    token = uuid.uuid4().hex
    claimed = AdBulkDeleteItem.query.filter_by(id=item.id, status='pending').update(
        {'status': 'processing', 'message': '正在复查域登录与保护状态', 'attempt_token': token, 'started_at': datetime.utcnow()}, synchronize_session=False)
    if claimed:
        precreate_audit('批量删除前复查', item.employee_id, f'批次:{batch.id}；仅用户对象，计算机保留')
    db.session.commit()
    if not claimed:
        db.session.expire_all()
        return precreate_response({'success': True, 'batch': bulk_delete_batch_data(batch), 'waiting': True})
    original = json.loads(item.snapshot)
    sent = False
    try:
        with bulk_delete_directory(spec['write_host']) as directory:
            if directory.controllers != spec['controllers'] or directory.write_host != spec['write_host']:
                raise PrecreateError('域控列表已变化，请重新筛选', 409)
            account, peers = directory.inspect(original['guid'])
            if not account:
                status, message = 'absent', '原对象已不存在；未发送删除，不认定为本批次删除成功'
            else:
                source_batch, origin = bulk_delete_origin(spec['source_id'])
                source_item = next((row for row in source_batch.items if row.employee_id == item.employee_id), None)
                reason = bulk_delete_unissued(directory, account, peers, source_item, origin, bulk_delete_activity({item.employee_id}))
                if any(account[key] != original[key] for key in ('employee_id', 'guid', 'dn', 'created', 'usn', 'uac')):
                    reason = '账号自预览后发生变化，已跳过；请重新筛选'
                if reason:
                    status, message = 'skipped', reason
                else:
                    db.session.expire_all()
                    if not is_super_admin_user() or get_setting('allow_delete_user', 'true') != 'true':
                        raise PrecreateError('执行前权限或删除开关已变化，已停止', 403)
                    sent = True
                    removed = directory.delete(account)
                    remaining, _ = directory.inspect(original['guid'])
                    if remaining:
                        status, message = 'unknown', '删除后仍查到原对象，已暂停，请人工核对'
                    elif removed:
                        status, message = 'deleted', '用户已删除并回读确认；所有计算机均保留'
                    else:
                        status, message = 'absent', '原对象已不存在；未重复删除'
    except PrecreateError as error:
        status = 'unknown' if sent and error.status != 400 else 'failed'
        message = str(error)
    finished = AdBulkDeleteItem.query.filter_by(id=item.id, attempt_token=token, status='processing').update(
        {'status': status, 'message': message, 'finished_at': datetime.utcnow()}, synchronize_session=False)
    if finished:
        precreate_audit('批量删除用户', item.employee_id, f'批次:{batch.id}；{message}；姓名:{original["name"]}；部门:{original["department"]}')
    db.session.commit()
    db.session.expire_all()
    return precreate_response({'success': True, 'batch': bulk_delete_batch_data(batch), 'waiting': False})


@app.route('/api/admin/ad-users/reserve-id', methods=['POST'])
@admin_required
@permission_required('edit_user')
def admin_reserve_employee_id():
    """超级管理员按新员工序列生成并预留下一个工号。"""
    user = current_admin_user()
    if not user or user.role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以创建新员工账号'})
    try:
        record = reserve_next_employee_id(current_admin_username())
        return jsonify({
            'success': True,
            'employee_id': record.employee_id,
            'reservation_token': record.reservation_token
        })
    except LDAPException:
        return jsonify({'success': False, 'message': '连接AD失败，无法生成下一个工号'})
    except RuntimeError as e:
        return jsonify({'success': False, 'message': str(e)})
    except Exception as e:
        app.logger.error(f'生成下一个新员工工号失败: {e}')
        return jsonify({'success': False, 'message': '生成工号失败，请联系IT'})


@app.route('/api/admin/ad-users/create', methods=['POST'])
@admin_required
@permission_required('edit_user')
def admin_create_employee_account():
    """使用管理员自定义或顺序生成的工号创建新员工AD账号。"""
    user = current_admin_user()
    if not user or user.role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以创建新员工账号'})

    data = request.get_json(silent=True) or {}
    employee_id = (data.get('employee_id') or '').strip().lower()
    reservation_token = (data.get('reservation_token') or '').strip()
    full_name = (data.get('full_name') or '').strip()
    password = data.get('password') or ''
    department = (data.get('department') or '').strip()
    email = (data.get('email') or '').strip()
    manager_name = (data.get('manager_name') or '').strip()
    job_title = (data.get('job_title') or '').strip()
    note = (data.get('note') or '').strip()
    must_change_next_login = bool(data.get('must_change_next_login', True))
    operator = current_admin_username()

    if not is_valid_employee_id(employee_id):
        return jsonify({'success': False, 'message': '工号格式不符合企业设置'})

    if reservation_token:
        record = EmployeeAccountProvision.query.filter_by(
            employee_id=employee_id,
            reservation_token=reservation_token
        ).first()
        if not record or record.created_by != operator:
            return jsonify({'success': False, 'message': '工号预留信息已失效，请重新生成'})
    else:
        try:
            record = reserve_specific_employee_id(employee_id, operator)
        except ValueError as e:
            return jsonify({'success': False, 'message': str(e)})
        except LDAPException:
            return jsonify({'success': False, 'message': '连接AD失败，无法检查工号'})
        except Exception as e:
            app.logger.error(f'预留自定义工号失败: {e}')
            return jsonify({'success': False, 'message': '检查工号失败，请联系IT'})

    if record.status == 'active':
        return jsonify({
            'success': True,
            'employee_id': record.employee_id,
            'message': f'账号 {record.employee_id} 已创建'
        })
    if not full_name or len(full_name) > 80:
        return jsonify({'success': False, 'message': '请填写员工姓名'})
    password_ok, password_message = validate_password(password)
    if not password_ok:
        return jsonify({'success': False, 'message': password_message})
    if email and not is_valid_email(email):
        return jsonify({'success': False, 'message': '邮箱格式不正确'})
    optional_fields = {
        '部门': (department, 80),
        '直属领导': (manager_name, 80),
        '职位': (job_title, 80),
        '备注': (note, 500)
    }
    for label, (value, max_length) in optional_fields.items():
        if len(value) > max_length:
            return jsonify({'success': False, 'message': f'{label}内容过长'})

    record.full_name = full_name
    record.department = department
    record.email = email
    record.manager_name = manager_name
    record.job_title = job_title
    record.note = note
    record.message = '正在创建AD账号'
    db.session.commit()

    success, message = create_ad_user(
        employee_id, email, password, full_name, department,
        manager_name=manager_name, job_title=job_title, note=note
    )
    if not success:
        record.status = 'reserved'
        record.message = message
        db.session.commit()
        write_admin_action('创建AD用户失败', employee_id, message, request.remote_addr)
        return jsonify({'success': False, 'message': message})

    warning = ''
    if must_change_next_login:
        changed, reason = force_password_change_next_login(employee_id)
        if not changed:
            warning = f'；账号已创建，但下次登录改密设置失败：{reason}'

    record.status = 'active'
    record.message = f'AD账号创建成功{warning}'
    db.session.commit()
    detail = (
        f'姓名:{full_name} | 部门:{department or "未填写"} | '
        f'邮箱:{email or "未填写"} | 下次登录改密:{"是" if must_change_next_login else "否"}'
    )
    write_admin_action('创建AD用户', employee_id, detail, request.remote_addr)
    return jsonify({
        'success': True,
        'employee_id': employee_id,
        'message': f'创建成功：{employee_id} / {full_name}{warning}'
    })


@app.route('/api/admin/disable', methods=['POST'])
@admin_required
@permission_required('disable_user')
def admin_disable():
    """
    禁用AD账号（可恢复）
    把 userAccountControl 的第2位设为1 → 账号禁用，无法登录
    账号数据还在，随时可以重新启用
    """
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    reason = data.get('reason', '').strip()
    client_ip = request.remote_addr
    if not is_valid_ad_account_name(employee_id):
        return jsonify(success=False, message='账号名格式不正确'), 400
    if not reason:
        return jsonify({'success': False, 'message': '请输入禁用原因'})

    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={employee_id})',
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'description', 'userAccountControl']
        )

        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '用户不存在'})

        user_dn   = str(conn.entries[0].distinguishedName)
        full_name = str(conn.entries[0].description) if conn.entries[0].description else employee_id

        uac = get_entry_text(conn.entries[0], 'userAccountControl')
        if not uac.isdecimal():
            conn.unbind()
            return jsonify(success=False, message='无法读取账号状态')
        delta = audit.account_state(uac, True)
        conn.modify(user_dn, {'userAccountControl': [(ldap3.MODIFY_REPLACE, [int(uac) | 2])]})

        if conn.result['result'] == 0:
            conn.unbind()
            write_admin_action('禁用账号', employee_id, f"姓名:{full_name} | 原因:{reason}", client_ip, changes=delta)
            return jsonify({'success': True, 'message': f'账号 {employee_id}（{full_name}）已禁用'})
        else:
            conn.unbind()
            return jsonify({'success': False, 'message': f'禁用失败：{conn.result.get("description")}'})

    except Exception as e:
        app.logger.error(f"禁用账号失败: {e}")
        return jsonify({'success': False, 'message': '操作失败，请联系IT'})


@app.route('/api/admin/enable', methods=['POST'])
@admin_required
@permission_required('disable_user')
def admin_enable():
    """
    启用AD账号（禁用后可以重新启用）
    仅清除禁用位
    """
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    client_ip = request.remote_addr
    if not is_valid_ad_account_name(employee_id):
        return jsonify(success=False, message='账号名格式不正确'), 400

    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={employee_id})',
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'description', 'userAccountControl']
        )

        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '用户不存在'})

        user_dn   = str(conn.entries[0].distinguishedName)
        full_name = str(conn.entries[0].description) if conn.entries[0].description else employee_id

        uac = get_entry_text(conn.entries[0], 'userAccountControl')
        if not uac.isdecimal():
            conn.unbind()
            return jsonify(success=False, message='无法读取账号状态')
        delta = audit.account_state(uac, False)
        conn.modify(user_dn, {'userAccountControl': [(ldap3.MODIFY_REPLACE, [int(uac) & ~2])]})

        if conn.result['result'] == 0:
            conn.unbind()
            write_admin_action('启用账号', employee_id, f"姓名:{full_name}", client_ip, changes=delta)
            return jsonify({'success': True, 'message': f'账号 {employee_id}（{full_name}）已重新启用'})
        else:
            conn.unbind()
            return jsonify({'success': False, 'message': f'启用失败：{conn.result.get("description")}'})

    except Exception as e:
        app.logger.error(f"启用账号失败: {e}")
        return jsonify({'success': False, 'message': '操作失败，请联系IT'})


@app.route('/api/admin/delete', methods=['POST'])
@admin_required
@permission_required('delete_user')
def admin_delete():
    """
    彻底删除AD用户账号（不可恢复），不删除任何关联计算机对象。
    删除前请确认已禁用或确认离职
    操作记录写入admin.log
    """
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    confirm_text = data.get('confirm_text', '').strip()
    approval_id = data.get('approval_id')
    client_ip = request.remote_addr

    if not is_valid_ad_account_name(employee_id):
        return jsonify(success=False, message='账号名格式不正确'), 400
    if get_setting('allow_delete_user', 'true') != 'true':
        return jsonify({'success': False, 'message': '系统设置已关闭删除AD用户功能'})
    if confirm_text.upper() != 'YES':
        return jsonify({'success': False, 'message': '请输入 YES 后再删除'})
    approval = None
    if not approval_id and not is_super_admin_user():
        approval = create_pending_approval(
            '删除AD用户',
            employee_id,
            {'employee_id': employee_id, 'confirm_text': 'YES'},
            f'请求删除AD用户 {employee_id}，关联计算机保留'
        )
        write_admin_action('发起删除审批', employee_id, f"审批ID:{approval.id}", client_ip)
        return jsonify({'success': False, 'need_approval': True, 'approval_id': approval.id,
                        'message': f'已创建审批 #{approval.id}，需要另一位有权限的管理员批准后再执行'})

    if approval_id:
        approval, err = validate_approval(approval_id, '删除AD用户', employee_id, employee_id=employee_id)
        if err:
            return jsonify({'success': False, 'message': err})

    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={employee_id}))',
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'description', 'department']
        )

        if len(conn.entries) != 1 or conn.result.get('result') != 0:
            conn.unbind()
            return jsonify(success=False, message='无法唯一确认用户，请重新查询')

        user_dn    = str(conn.entries[0].distinguishedName)
        full_name  = str(conn.entries[0].description) if conn.entries[0].description else employee_id
        department = str(conn.entries[0].department)  if conn.entries[0].department  else '未知'
        if not claim_approval(approval):
            conn.unbind()
            return jsonify(success=False, message='审批已被执行'), 409
        conn.delete(user_dn)

        if conn.result['result'] == 0:
            conn.unbind()
            if approval:
                approval.status = 'executed'
                approval.executed_at = datetime.utcnow()
            write_admin_action(
                '删除账号',
                employee_id,
                f"姓名:{full_name} | 部门:{department} | 仅删除用户，关联计算机保留",
                client_ip
            )
            msg = f'账号 {employee_id}（{full_name}）已删除，关联计算机已保留'
            return jsonify({'success': True, 'message': msg})
        else:
            conn.unbind()
            return jsonify({'success': False, 'message': f'删除失败：{conn.result.get("description")}'})

    except Exception as e:
        app.logger.error(f"删除账号失败: {e}")
        return jsonify({'success': False, 'message': '操作失败，请联系IT'})


@app.route('/api/admin/update_user', methods=['POST'])
@admin_required
@permission_required('edit_user')
def admin_update_user():
    """修改AD用户基础信息：姓名/描述、部门、邮箱、直属领导。工号不允许修改。"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    new_employee_id = employee_id
    full_name = data.get('full_name', '').strip()
    department = data.get('department', '').strip()
    email = data.get('email', '').strip().lower()
    manager_query = data.get('manager', '').strip()
    clear_manager = bool(data.get('clear_manager'))
    client_ip = request.remote_addr

    if not is_valid_ad_account_name(employee_id):
        return jsonify({'success': False, 'message': '账号名格式不正确，只允许字母、数字、点、下划线和横线'})
    if email and not is_valid_email(email):
        return jsonify({'success': False, 'message': '邮箱格式不正确'})
    if len(manager_query) > 64:
        return jsonify({'success': False, 'message': '直属领导姓名过长'})

    search_filter = f'(sAMAccountName={employee_id})'
    if 'object_guid' in data:
        search_filter = precreated_user_filter(employee_id, data['object_guid'])
        if not search_filter:
            return jsonify({'success': False, 'message': '预建账号链接无效，请重新检测'}), 400
    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=search_filter,
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'description', 'department', 'mail', 'info', 'manager']
        )
        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '用户不存在'})

        current_entry = conn.entries[0]
        user_dn = str(current_entry.distinguishedName)

        changes = {
            'description': [(ldap3.MODIFY_REPLACE, [full_name or new_employee_id])]
        }
        if department:
            changes['department'] = [(ldap3.MODIFY_REPLACE, [department])]
        elif get_entry_text(current_entry, 'department'):
            changes['department'] = [(ldap3.MODIFY_DELETE, [])]
        if email:
            changes['mail'] = [(ldap3.MODIFY_REPLACE, [email])]
        elif get_entry_text(current_entry, 'mail'):
            changes['mail'] = [(ldap3.MODIFY_DELETE, [])]
        manager_label = '未修改'
        info = get_entry_text(current_entry, 'info')
        current_manager, notes = split_manager_info(info)
        manager_dn = get_entry_text(current_entry, 'manager')
        before = dict(name=get_entry_text(current_entry, 'description'), department=get_entry_text(current_entry, 'department'),
                      email=get_entry_text(current_entry, 'mail'),
                      manager=current_manager or manager_dn.partition(',')[0].partition('=')[2] or manager_dn)
        after = dict(name=full_name or new_employee_id, department=department, email=email)
        if manager_query or clear_manager:
            after['manager'] = manager_query
        if manager_query:
            if manager_query != current_manager:
                updated = f'直属领导：{manager_query}；{notes}' if notes else manager_query
                changes['info'] = [(ldap3.MODIFY_REPLACE, [updated])]
            manager_label = manager_query
        elif clear_manager:
            if info != notes:
                changes['info'] = [(ldap3.MODIFY_REPLACE, [notes])] if notes else [(ldap3.MODIFY_DELETE, [])]
            if get_entry_text(current_entry, 'manager'):
                changes['manager'] = [(ldap3.MODIFY_DELETE, [])]
            manager_label = '已清空'
        conn.modify(user_dn, changes)

        if conn.result['result'] == 0:
            conn.unbind()
            write_admin_action(
                '修改用户信息',
                employee_id,
                f"姓名:{full_name} | 部门:{department} | 邮箱:{email} | 直属领导:{manager_label}",
                client_ip, changes=audit.diff(audit.PROFILE, before, after)
            )
            return jsonify({'success': True, 'message': '用户信息已更新'})

        reason = conn.result.get('description', '未知错误')
        conn.unbind()
        return jsonify({'success': False, 'message': f'修改失败：{reason}'})

    except Exception as e:
        app.logger.error(f"修改用户信息失败: {e}")
        return jsonify({'success': False, 'message': '操作失败，请联系IT'})


@app.route('/api/admin/lock', methods=['POST'])
@admin_required
@permission_required('lock_user')
def admin_lock():
    """锁定功能已取消：生产操作统一使用禁用/解锁。"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    write_admin_action('锁定功能已取消', employee_id or '-', '请使用禁用账号；解锁功能仍保留', request.remote_addr)
    return jsonify({'success': False, 'message': '锁定功能已取消，请使用“禁用账号”；解锁功能仍可使用'})


@app.route('/api/admin/unlock', methods=['POST'])
@admin_required
@permission_required('unlock_user')
def admin_unlock():
    """解锁账号：清空AD锁定时间，并清除禁用位。"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    client_ip = request.remote_addr
    if not is_valid_ad_account_name(employee_id):
        return jsonify(success=False, message='账号名格式不正确'), 400

    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={employee_id})',
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'description', 'userAccountControl']
        )
        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '用户不存在'})

        entry = conn.entries[0]
        user_dn = str(entry.distinguishedName)
        full_name = str(entry.description) if entry.description else employee_id
        raw = get_entry_text(entry, 'userAccountControl')
        if not raw.isdecimal():
            conn.unbind()
            return jsonify(success=False, message='无法读取账号状态')
        uac = int(raw)
        if uac & 2 and not has_permission('disable_user'):
            conn.unbind()
            return jsonify(success=False, message='没有启用账号权限'), 403
        conn.modify(user_dn, {
            'lockoutTime': [(ldap3.MODIFY_REPLACE, [0])],
            'userAccountControl': [(ldap3.MODIFY_REPLACE, [uac & ~2])]
        })

        if conn.result['result'] == 0:
            conn.unbind()
            write_admin_action('解锁账号', employee_id, f"姓名:{full_name}", client_ip,
                               changes=audit.account_state(uac, False))
            return jsonify({'success': True, 'message': f'账号 {employee_id} 已解锁'})

        reason = conn.result.get('description', '未知错误')
        conn.unbind()
        return jsonify({'success': False, 'message': f'解锁失败：{reason}'})
    except Exception as e:
        app.logger.error(f"解锁账号失败: {e}")
        return jsonify({'success': False, 'message': '操作失败，请联系IT'})


@app.route('/api/admin/reset_password', methods=['POST'])
@admin_required
@permission_required('reset_password')
def admin_reset_password():
    """管理员直接重置用户密码。"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    new_password = data.get('new_password', '').strip()
    must_change_next_login = bool(data.get('must_change_next_login'))
    client_ip = request.remote_addr
    if not is_valid_ad_account_name(employee_id):
        return jsonify(success=False, message='账号名格式不正确'), 400

    ok, err = validate_password(new_password)
    if not ok:
        return jsonify({'success': False, 'message': err})

    success, message, full_name = reset_ad_password(employee_id, new_password)
    password_updated = success
    if password_updated:
        PasswordResetToken.query.filter_by(employee_id=employee_id, is_used=False).update({'is_used': True})
    if success and must_change_next_login:
        try:
            changed, reason = force_password_change_next_login(employee_id)
            if changed:
                message = '密码已重置，并已要求用户下次登录修改密码'
            else:
                success = False
                message = f'密码已重置，但设置下次登录改密失败：{reason}'
        except Exception as e:
            app.logger.error(f"设置下次登录改密失败: {e}")
            success = False
            message = '密码已重置，但设置下次登录改密失败，请联系IT'

    db.session.add(RegisterLog(
        employee_id=employee_id,
        status='admin_reset_success' if success else 'admin_reset_failed',
        message=message,
        ip_address=client_ip
    ))
    write_admin_action(
        '管理员重置密码',
        employee_id,
        f"姓名:{full_name or employee_id} | 下次登录改密:{'是' if must_change_next_login else '否'} | 结果:{message}",
        client_ip, changes=[dict(label='域账号密码', hidden=True)] if password_updated else []
    )
    return jsonify({'success': success, 'message': message})


@app.route('/api/admin/password_policy', methods=['POST'])
@admin_required
@permission_required('password_policy')
def admin_password_policy():
    """单用户密码策略：下次登录改密、永不过期、不能改密。"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip().lower()
    action = data.get('action', '').strip()
    enabled = bool(data.get('enabled', True))
    client_ip = request.remote_addr
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再执行密码策略'})

    if not is_valid_ad_account_name(employee_id):
        return jsonify({'success': False, 'message': '账号名格式不正确'})

    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(sAMAccountName={employee_id})',
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'description', 'userAccountControl']
        )
        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '用户不存在'})

        entry = conn.entries[0]
        user_dn = str(entry.distinguishedName)
        full_name = str(entry.description) if entry.description else employee_id
        uac = int(str(entry.userAccountControl)) if entry.userAccountControl else 512

        if action == 'must_change_next_login':
            conn.modify(user_dn, {'pwdLastSet': [(ldap3.MODIFY_REPLACE, [0])]})
            action_name = '设置下次登录改密'
        elif action == 'mark_password_changed_now':
            conn.modify(user_dn, {'pwdLastSet': [(ldap3.MODIFY_REPLACE, [-1])]})
            action_name = '设置密码修改时间为当前'
        elif action == 'password_never_expires':
            new_uac = (uac | 65536) if enabled else (uac & ~65536)
            conn.modify(user_dn, {'userAccountControl': [(ldap3.MODIFY_REPLACE, [new_uac])]})
            action_name = '开启密码永不过期' if enabled else '关闭密码永不过期'
        elif action == 'cannot_change_password':
            new_uac = (uac | 64) if enabled else (uac & ~64)
            conn.modify(user_dn, {'userAccountControl': [(ldap3.MODIFY_REPLACE, [new_uac])]})
            action_name = '开启用户不能改密' if enabled else '关闭用户不能改密'
        else:
            conn.unbind()
            return jsonify({'success': False, 'message': '未知密码策略操作'})

        if conn.result['result'] == 0:
            conn.unbind()
            delta = []
            if action in ('password_never_expires', 'cannot_change_password'):
                bit = 65536 if action == 'password_never_expires' else 64
                delta = audit.diff({'flag': '密码永不过期' if bit == 65536 else '禁止用户改密'},
                                   {'flag': bool(uac & bit)}, {'flag': enabled})
            write_admin_action(action_name, employee_id, f"姓名:{full_name}", client_ip, changes=delta)
            return jsonify({'success': True, 'message': f'{action_name}成功'})

        reason = conn.result.get('description', '未知错误')
        conn.unbind()
        return jsonify({'success': False, 'message': f'操作失败：{reason}'})
    except Exception as e:
        app.logger.error(f"密码策略操作失败: {e}")
        return jsonify({'success': False, 'message': '操作失败，请联系IT'})


@app.route('/api/admin/password_policy/batch', methods=['POST'])
@admin_required
@permission_required('password_policy')
def admin_password_policy_batch():
    """批量密码策略：只允许超级管理员执行。"""
    data = request.get_json()
    action = data.get('action', '').strip()
    confirm_text = data.get('confirm_text', '').strip()
    approval_id = data.get('approval_id')
    client_ip = request.remote_addr

    if current_admin_user().role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以执行批量密码策略'})
    if confirm_text.upper() != 'YES':
        return jsonify({'success': False, 'message': '请输入 YES 后再执行批量操作'})
    if action not in ['must_change_next_login_all', 'mark_password_changed_now_all']:
        return jsonify({'success': False, 'message': '未知批量操作'})
    if not approval_id:
        approval = create_pending_approval(
            '批量密码策略',
            'ALL',
            {'action': action, 'confirm_text': confirm_text},
            f'请求执行批量密码策略：{action}'
        )
        write_admin_action('发起批量密码策略审批', 'ALL', f"审批ID:{approval.id} | 动作:{action}", client_ip)
        return jsonify({'success': False, 'need_approval': True, 'approval_id': approval.id,
                        'message': f'已创建审批 #{approval.id}，需要另一位有权限的管理员批准后再执行'})

    approval, err = validate_approval(approval_id, '批量密码策略', 'ALL', action=action)
    if err:
        return jsonify({'success': False, 'message': err})

    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=employee_filter(),
            search_scope=ldap3.SUBTREE,
            attributes=['distinguishedName', 'sAMAccountName']
        )
        if conn.result.get('result') != 0:
            conn.unbind()
            return jsonify(success=False, message='未能完整读取用户列表，请核对目录查询结果'), 503
        if not claim_approval(approval):
            conn.unbind()
            return jsonify(success=False, message='审批已被执行'), 409
        target_value = 0 if action == 'must_change_next_login_all' else -1
        action_name = '批量设置下次登录改密' if target_value == 0 else '批量设置密码修改时间为当前'
        ok_count = 0
        fail_count = 0

        for entry in conn.entries:
            if not is_valid_employee_id(get_entry_text(entry, 'sAMAccountName')):
                continue
            user_dn = str(entry.distinguishedName)
            conn.modify(user_dn, {'pwdLastSet': [(ldap3.MODIFY_REPLACE, [target_value])]})
            if conn.result['result'] == 0:
                ok_count += 1
            else:
                fail_count += 1

        conn.unbind()
        approval.status = 'executed'
        approval.executed_at = datetime.utcnow()
        write_admin_action(action_name, 'ALL', f"成功:{ok_count} | 失败:{fail_count}", client_ip)
        return jsonify({'success': True, 'message': f'{action_name}完成，成功 {ok_count} 个，失败 {fail_count} 个'})
    except Exception as e:
        app.logger.error(f"批量密码策略失败: {e}")
        return jsonify({'success': False, 'message': '批量操作失败，请联系IT'})


@app.route('/api/admin/domain_password_policy', methods=['GET'])
@admin_required
@permission_required('password_policy')
def domain_password_policy_get():
    conn = None
    try:
        conn = get_ad_connection()
        # get_info=ldap3.ALL already loads RootDSE fields outside the AD object schema.
        server_info = conn.server.info
        domain_contexts = server_info.other.get('defaultNamingContext', []) if server_info else []
        domain_dn = domain_contexts[0] if domain_contexts else ''
        if not domain_dn:
            raise ValueError('AD 未返回默认域 DN')
        conn.search(
            search_base=domain_dn,
            search_filter='(objectClass=domainDNS)',
            search_scope=ldap3.BASE,
            attributes=['minPwdLength', 'minPwdAge', 'maxPwdAge', 'pwdHistoryLength', 'pwdProperties']
        )
        if not conn.entries:
            raise ValueError('AD 未返回域密码策略')
        entry = conn.entries[0]

        def policy_integer(attr):
            values = entry[attr].raw_values
            if not values:
                raise ValueError(f'AD 未返回 {attr}')
            return int(values[0])

        min_age = policy_integer('minPwdAge')
        max_age = policy_integer('maxPwdAge')
        properties = policy_integer('pwdProperties')
        return jsonify({
            'success': True,
            'policy': {
                'min_password_length': policy_integer('minPwdLength'),
                'min_age_seconds': abs(min_age) / 10_000_000,
                'max_age_seconds': None if max_age == -(2 ** 63) else abs(max_age) / 10_000_000,
                'max_age_never_expires': max_age == -(2 ** 63),
                'password_history_count': policy_integer('pwdHistoryLength'),
                'complexity_enabled': bool(properties & 1),
                'reversible_encryption_enabled': bool(properties & 16)
            }
        })
    except Exception as e:
        app.logger.warning(f'读取域密码策略失败: {e}')
        return jsonify({'success': False, 'message': '读取 AD 域密码策略失败，请检查 AD 连接或权限'}), 503
    finally:
        if conn:
            conn.unbind()


def get_gpo_ad_connection():
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED,
                     ca_certs_file=runtime()['GPO_LDAP_CA_CERTS_FILE'] or None)
    server = ldap3.Server(runtime()['GPO_LDAP_SERVER'] or runtime()['AD_SERVER'],
                          port=runtime()['AD_PORT'], use_ssl=True, tls=tls, get_info=ldap3.ALL, connect_timeout=10)
    return ldap3.Connection(server, user=runtime()['AD_BIND_USER'],
                            password=runtime()['AD_BIND_PASSWORD'], authentication=ldap3.SIMPLE,
                            auto_bind=True, receive_timeout=15)


@app.route('/api/admin/domain_password_policy/gpo', methods=['GET', 'POST'])
@app.route('/api/admin/domain_password_policy/gpo/preview', methods=['POST'])
@admin_required
@permission_required('password_policy')
def domain_password_policy_gpo():
    if not is_super_admin_user():
        return jsonify(success=False, message='仅超级管理员可管理域密码策略'), 403
    enabled = runtime()['GPO_PASSWORD_POLICY_ENABLED']
    writable = runtime()['GPO_PASSWORD_POLICY_WRITE_ENABLED']
    if not enabled:
        return jsonify(success=request.method == 'GET', enabled=False, writable=False,
                       message='GPO 接入未启用，当前仅展示 AD 域对象策略'), 200 if request.method == 'GET' else 403
    conn = None
    preview = request.path.endswith('/preview')
    try:
        if request.method == 'GET':
            session.setdefault('domain_policy_csrf', secrets.token_urlsafe(32))
        else:
            token = request.headers.get('X-CSRF-Token', '')
            expected = session.get('domain_policy_csrf', '')
            if not expected or not secrets.compare_digest(token, expected):
                raise PolicyError('页面校验已失效，请刷新后重试', 403)
            if not writable:
                raise PolicyError('GPO 写入开关未启用', 403)
            data = request.get_json(silent=True)
            if not isinstance(data, dict) or set(data) - {'revision', 'changes', 'confirm_text'}:
                raise PolicyError('请求格式无效')
            validate_gpo_changes(data.get('changes'))
            if not isinstance(data.get('revision'), str) or not 1 <= len(data['revision']) <= 128:
                raise PolicyError('缺少有效的 GPO 版本，请刷新后重试')
            payload_hash = hashlib.sha256(json.dumps(
                [data.get('revision'), data.get('changes')], sort_keys=True, allow_nan=False
            ).encode()).hexdigest()
            if not preview:
                ticket = session.pop('domain_policy_preview', {})
                if (ticket.get('hash') != payload_hash or time.time() - ticket.get('at', 0) > 300
                        or data.get('confirm_text') != 'YES'):
                    raise PolicyError('请重新预览变更，并输入 YES 确认', 409)
        smb_username = runtime()['GPO_SMB_USERNAME']
        smb_password = runtime()['GPO_SMB_PASSWORD']
        if bool(smb_username) != bool(smb_password):
            raise PolicyError('GPO_SMB_USERNAME 和 GPO_SMB_PASSWORD 必须同时填写或同时留空', 503)
        conn = get_gpo_ad_connection()
        editor = GpoPasswordPolicy(
            conn, os.path.join(app.instance_path, 'gpo_password_policy_backups'),
            guid=runtime()['GPO_PASSWORD_POLICY_GUID'],
            username=smb_username or runtime().get('AD_BIND_USER', ''),
            password=smb_password or runtime().get('AD_BIND_PASSWORD', ''))
        if request.method == 'GET':
            result = editor.read()
        elif preview:
            result = editor.preview(data.get('revision'), data.get('changes'))
            session['domain_policy_preview'] = {'hash': payload_hash, 'at': time.time()}
        else:
            write_admin_action('域密码策略保存开始', editor.guid,
                               json.dumps(data['changes'], ensure_ascii=False), request.remote_addr)
            result = editor.save(data.get('revision'), data.get('changes'))
            result['message'] = '已写入真实 GPO 并回读校验；域控应用或复制可能尚未完成'
            try:
                write_admin_action('域密码策略保存完成', editor.guid,
                                   f"版本:{result['source']['version']} 备份:{result['backup_id']}", request.remote_addr,
                                   changes=[dict(label=audit.POLICY[item['key']], before=item['before'], after=item['after'])
                                            for item in result.get('diff', []) if item['key'] in audit.POLICY])
            except Exception:
                db.session.rollback()
                app.logger.error('GPO 已保存，但完成审计记录失败，备份:%s', result['backup_id'])
                result['message'] += '；完成审计记录失败，请核查后台日志'
        return jsonify(success=True, enabled=True, writable=writable,
                       csrf_token=session['domain_policy_csrf'], **result)
    except PolicyError as exc:
        app.logger.warning('域密码策略 GPO 操作失败:%s 备份:%s', str(exc), exc.backup_id)
        return jsonify(success=False, message=str(exc), backup_id=exc.backup_id,
                       recovery_required=exc.recovery_required), exc.status
    except Exception as exc:
        db.session.rollback()
        # Authentication/library exception strings may contain sensitive connection details.
        app.logger.warning('域密码策略 GPO 操作失败，异常类型:%s', type(exc).__name__)
        return jsonify(success=False, message='GPO 操作失败，请检查 LDAPS、加密 SMB(445)、账号权限和备份目录'), 503
    finally:
        if conn:
            try:
                conn.unbind()
            except Exception:
                app.logger.warning('GPO 操作后关闭 LDAP 连接失败')


@app.route('/api/admin/gpo-endpoint/<kind>', methods=['GET', 'POST'])
@app.route('/api/admin/gpo-endpoint/<kind>/preview', methods=['POST'])
@admin_required
@permission_required('password_policy')
def gpo_endpoint_policy(kind):
    if not is_super_admin_user():
        return jsonify(success=False, message='仅超级管理员可管理设备组策略'), 403
    if kind not in ('lock', 'usb', 'software'):
        return jsonify(success=False, message='不支持的策略类型'), 404
    enabled = runtime()['GPO_ENDPOINT_POLICY_ENABLED']
    writable = runtime()['GPO_ENDPOINT_POLICY_WRITE_ENABLED']
    if not enabled:
        return jsonify(success=request.method == 'GET', enabled=False, writable=False,
                       message='设备组策略接入未启用；尚未读取或修改 AD'), 200 if request.method == 'GET' else 403
    conn = None
    preview = request.path.endswith('/preview')
    csrf_key, preview_key = 'endpoint_policy_csrf', 'endpoint_policy_preview_' + kind
    try:
        if request.method == 'GET':
            session.setdefault(csrf_key, secrets.token_urlsafe(32))
        else:
            expected, token = session.get(csrf_key, ''), request.headers.get('X-CSRF-Token', '')
            if not expected or not secrets.compare_digest(expected, token):
                raise PolicyError('页面校验已失效，请刷新后重试', 403)
            if not writable:
                raise PolicyError('设备组策略写入未启用', 403)
            if not request.is_json or (request.content_length or 0) > 65536:
                raise PolicyError('请求格式或大小无效')
            data = request.get_json(silent=True)
            if not isinstance(data, dict) or set(data) - {'revision', 'policy', 'confirm_text', 'confirm_scope'}:
                raise PolicyError('请求格式无效')
            validate_endpoint_policy(kind, data.get('policy'), runtime()['GPO_SOFTWARE_SOURCE_ROOT'])
            if not isinstance(data.get('revision'), str) or not re.fullmatch('[a-f0-9]{64}', data['revision']):
                raise PolicyError('缺少有效版本，请重新读取 GPO')
            payload_hash = hashlib.sha256(json.dumps([kind, data['revision'], data['policy']],
                sort_keys=True, allow_nan=False).encode()).hexdigest()
            if not preview:
                ticket = session.pop(preview_key, {})
                if (ticket.get('hash') != payload_hash or not 0 <= time.time() - ticket.get('at', 0) <= 300 or
                        data.get('confirm_text') != 'YES' or data.get('confirm_scope') != runtime()['AD_BASE_DN']):
                    raise PolicyError('请重新预览，确认全域影响范围并输入 YES', 409)
        guids = {name: runtime()['GPO_ENDPOINT_' + name.upper() + '_GUID'].strip('{}').lower()
                 for name in ('lock', 'usb', 'software')}
        password_guid = runtime()['GPO_PASSWORD_POLICY_GUID'].strip('{}').lower()
        if (not guids[kind] or guids[kind] == password_guid or
                any(guids[kind] == value for name, value in guids.items() if name != kind)):
            raise PolicyError('三项功能必须配置不同的独立 GPO GUID，不能复用密码策略 GPO', 503)
        smb_username, smb_password = runtime()['GPO_SMB_USERNAME'], runtime()['GPO_SMB_PASSWORD']
        if bool(smb_username) != bool(smb_password):
            raise PolicyError('GPO SMB 账号和密码必须同时填写或同时留空', 503)
        conn = get_gpo_ad_connection()
        editor = GpoEndpointPolicy(conn, os.path.join(app.instance_path, 'gpo_endpoint_backups'),
            kind=kind, guid=guids[kind], domain_dn=runtime()['AD_BASE_DN'],
            username=smb_username or runtime().get('AD_BIND_USER', ''),
            password=smb_password or runtime().get('AD_BIND_PASSWORD', ''),
            software_root=runtime()['GPO_SOFTWARE_SOURCE_ROOT'])
        if request.method == 'GET':
            result = editor.read()
        elif preview:
            result = editor.preview(data['revision'], data['policy'])
            session[preview_key] = {'hash': payload_hash, 'at': time.time()}
        else:
            if not is_super_admin_user() or not runtime()['GPO_ENDPOINT_POLICY_WRITE_ENABLED']:
                raise PolicyError('写入权限或开关已变化，已停止', 403)
            write_admin_action('设备组策略保存开始', editor.guid,
                json.dumps({'kind': kind, 'policy': data['policy'], 'domain': runtime()['AD_BASE_DN']}, ensure_ascii=False), request.remote_addr)
            result = editor.save(data['revision'], data['policy'])
            result['message'] = '已写入真实 GPO 并回读校验；不代表客户端已应用，未执行远程刷新或重启'
            try:
                write_admin_action('设备组策略保存完成', editor.guid,
                    f"类型:{kind} 版本:{result['source']['version']} 备份:{result['backup_id']}", request.remote_addr,
                    changes=audit.diff(audit.POLICY, result.pop('previous_policy', {}), result.get('policy', {})))
            except Exception:
                db.session.rollback()
                app.logger.error('设备 GPO 已保存，但完成审计记录失败，备份:%s', result['backup_id'])
                result['message'] += '；完成审计记录失败，请核查后台日志'
        response = jsonify(success=True, enabled=True, writable=writable, csrf_token=session[csrf_key],
            domain_dn=runtime()['AD_BASE_DN'], **result)
        response.headers['Cache-Control'] = 'no-store'
        return response
    except PolicyError as error:
        db.session.rollback()
        app.logger.warning('设备 GPO 操作失败，类型:%s 备份:%s', kind, error.backup_id)
        return jsonify(success=False, message=str(error), backup_id=error.backup_id,
            recovery_required=error.recovery_required), error.status
    except Exception as error:
        db.session.rollback()
        app.logger.warning('设备 GPO 操作失败，类型:%s 异常:%s', kind, type(error).__name__)
        return jsonify(success=False, message='GPO 操作失败，请检查 LDAPS、加密 SMB(445)、独立 GPO、共享目录及备份权限；不要重复提交'), 503
    finally:
        if conn:
            try:
                conn.unbind()
            except Exception:
                app.logger.warning('设备 GPO 操作后关闭 LDAP 连接失败')


@app.route('/api/admin/password_expire/settings', methods=['GET'])
@admin_required
@permission_required('password_policy')
def password_expire_settings_get():
    domain_max_age_days = None
    try:
        conn = get_ad_connection()
        domain_max_age_days = get_effective_password_max_age_days(conn)
        conn.unbind()
    except Exception as e:
        app.logger.warning(f"读取AD密码有效期失败: {e}")
    fallback_days = int(get_setting('password_expire_days', '90'))
    effective_days = domain_max_age_days
    return jsonify({
        'success': True,
        'settings': {
            'security_brand': get_setting('security_brand', '企业安全提醒'),
            'security_notice': get_setting('security_notice', '为了保障公司账号安全，请及时修改密码。'),
            'password_expire_days': str(fallback_days),
            'domain_password_max_age_days': domain_max_age_days,
            'effective_password_expire_days': effective_days,
            'password_reminder_days': get_setting('password_reminder_days', '15,7,1'),
            'password_reminder_enabled': get_setting('password_reminder_enabled', 'true'),
            'password_reminder_batch_size': get_setting('password_reminder_batch_size', '50'),
            'password_reminder_auto_time': get_setting('password_reminder_auto_time', '09:00')
        }
    })


@app.route('/api/admin/password_expire/settings', methods=['POST'])
@admin_required
@permission_required('password_policy')
def password_expire_settings_save():
    data = request.get_json()
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再保存提醒设置'})
    before, after = {}, {}
    for key in [
        'security_brand', 'security_notice', 'password_expire_days',
        'password_reminder_days', 'password_reminder_enabled',
        'password_reminder_batch_size', 'password_reminder_auto_time'
    ]:
        if key in data:
            before[key], after[key] = get_setting(key, ''), str(data[key])
    try:
        backups.validate_system(after, validate_computer_rule)
    except ValueError as exc:
        return jsonify(success=False, message=str(exc)), 400
    for key, value in after.items():
        set_setting(key, value)
    write_admin_action('修改密码到期提醒设置', 'SYSTEM', '更新提醒周期和邮件文案', request.remote_addr,
                       changes=audit.diff(audit.SYSTEM, before, after))
    return jsonify({'success': True, 'message': '密码到期提醒设置已保存'})


@app.route('/api/admin/password_expire/preview', methods=['GET'])
@admin_required
@permission_required('password_policy')
def password_expire_preview():
    """预览密码到期用户清单，不发送邮件。"""
    try:
        conn = get_ad_connection()
        rows, max_age_days, remind_days = build_password_expire_rows(conn)
        conn.unbind()
        counts = {
            'total': len(rows),
            'will_send': sum(1 for row in rows if row['will_send']),
            'expired': sum(1 for row in rows if row['days_left'] is not None and row['days_left'] < 0),
            'skipped': sum(1 for row in rows if not row['will_send'])
        }
        return jsonify({
            'success': True,
            'message': f"预览完成：可发送 {counts['will_send']} 人，未发送任何邮件",
            'max_age_days': max_age_days,
            'remind_days': remind_days,
            'counts': counts,
            'rows': rows
        })
    except Exception as e:
        app.logger.error(f"密码到期提醒预览失败: {e}")
        return jsonify({'success': False, 'message': '预览失败，请联系IT'})


def acquire_scheduler_lock(job_name, run_date):
    lock = SchedulerJobLock(job_name=job_name, run_date=run_date, status='running')
    try:
        db.session.add(lock)
        db.session.commit()
        return lock
    except IntegrityError:
        db.session.rollback()
        return None


def finish_scheduler_lock(lock, status, message):
    if not lock:
        return
    lock.status = status
    lock.message = message[:300] if message else ''
    lock.finished_at = datetime.utcnow()
    db.session.commit()


def acquire_reminder_send_lock(employee_id, remind_days, send_date):
    lock = PasswordReminderSendLock(
        employee_id=employee_id,
        remind_days=remind_days,
        send_date=send_date
    )
    try:
        db.session.add(lock)
        db.session.commit()
        return True
    except IntegrityError:
        db.session.rollback()
        return False


def perform_password_expire_scan(dry_run=False, ip_address='system', operator='system', use_job_lock=False):
    """执行密码到期扫描。dry_run只预览；use_job_lock用于自动任务防重复。"""
    if get_setting('password_reminder_enabled', 'true') != 'true':
        return {
            'success': False,
            'message': '密码到期提醒未启用',
            'sent': 0,
            'skipped': 0,
            'failed': 0,
            'rows': []
        }

    today = local_now().date()
    run_date = today.isoformat()
    job_lock = None
    if use_job_lock:
        job_lock = acquire_scheduler_lock('password_expire_daily', run_date)
        if not job_lock:
            return {
                'success': True,
                'message': f'{run_date} 自动任务已由其他进程执行或正在执行',
                'sent': 0,
                'skipped': 0,
                'failed': 0,
                'rows': []
            }

    sent = 0
    skipped = 0
    failed = 0
    try:
        batch_size = int(get_setting('password_reminder_batch_size', '50'))
        if batch_size < 1:
            raise ValueError('每批发送数量无效')
        conn = get_ad_connection()
        try:
            rows, max_age_days, remind_days = build_password_expire_rows(conn)
        finally:
            conn.unbind()

        matched = sum(1 for row in rows if row['will_send'])
        if dry_run:
            message = f'预览完成：符合发送条件 {matched} 人，未发送任何邮件。'
            write_admin_action('预览密码到期提醒扫描', 'ALL', f"可发送:{matched} | 总数:{len(rows)} | 有效期:{max_age_days}天", ip_address, admin_username=operator)
            return {
                'success': True,
                'message': message,
                'max_age_days': max_age_days,
                'remind_days': remind_days,
                'counts': {
                    'total': len(rows),
                    'will_send': matched,
                    'skipped': len(rows) - matched,
                    'expired': sum(1 for row in rows if row['days_left'] is not None and row['days_left'] < 0)
                },
                'rows': rows
            }

        for row in rows:
            if sent >= batch_size:
                break
            if not row['will_send']:
                skipped += 1
                continue

            employee_id = row['employee_id']
            full_name = row['full_name']
            email = row['email']
            days_left = row['days_left']
            pwd_dt = datetime.strptime(row['pwd_last_set'], '%Y-%m-%d %H:%M:%S') if row['pwd_last_set'] else None
            expire_at = datetime.strptime(row['expire_at'], '%Y-%m-%d %H:%M:%S') if row['expire_at'] else None

            if not acquire_reminder_send_lock(employee_id, days_left, run_date):
                skipped += 1
                continue

            ok = send_password_expire_email(email, employee_id, full_name, expire_at, days_left)
            db.session.add(PasswordExpireReminderLog(
                employee_id=employee_id,
                full_name=full_name,
                email=email,
                pwd_last_set=pwd_dt,
                expire_at=expire_at,
                remind_days=days_left,
                success=ok,
                message='发送成功' if ok else '邮件发送失败',
                ip_address=ip_address
            ))
            if ok:
                sent += 1
            else:
                failed += 1
            db.session.commit()

        message = f'扫描并发送完成：发送 {sent}，跳过 {skipped}，失败 {failed}'
        write_admin_action('执行密码到期提醒扫描', 'ALL', f"发送:{sent} | 跳过:{skipped} | 失败:{failed}", ip_address, admin_username=operator)
        finish_scheduler_lock(job_lock, 'done', message)
        return {
            'success': True,
            'message': message,
            'sent': sent,
            'skipped': skipped,
            'failed': failed
        }
    except Exception as e:
        db.session.rollback()
        app.logger.error("密码到期提醒扫描失败: %s", type(e).__name__)
        finish_scheduler_lock(job_lock, 'failed', type(e).__name__)
        return {
            'success': False,
            'message': '扫描失败，请联系IT',
            'sent': sent,
            'skipped': skipped,
            'failed': failed,
            'error': type(e).__name__
        }


@app.route('/api/admin/password_expire/run', methods=['POST'])
@admin_required
@permission_required('password_policy')
def password_expire_run():
    """手动执行密码到期提醒扫描；建议生产环境用cron每天调用一次。"""
    data = request.get_json(silent=True) or {}
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再执行扫描'})
    dry_run = bool(data.get('dry_run', False))
    result = perform_password_expire_scan(dry_run=dry_run, ip_address=request.remote_addr, operator=current_admin_username())
    return jsonify(result)


@app.route('/api/admin/password_expire/auto_run', methods=['POST'])
def password_expire_auto_run():
    """自动任务入口：使用数据库锁保证多 worker 只有一个真正执行。"""
    token = request.headers.get('X-Auto-Token') or request.args.get('token') or ''
    expected = get_setting('password_reminder_auto_token', '')
    is_local = request.remote_addr in ('127.0.0.1', '::1', 'localhost')
    if not is_local and (not expected or token != expected):
        return jsonify({'success': False, 'message': '自动任务密钥不正确'}), 403
    result = perform_password_expire_scan(
        dry_run=False,
        ip_address=request.remote_addr,
        operator='system-auto',
        use_job_lock=True
    )
    return jsonify(result), (200 if result.get('success') else 400)


@app.route('/api/admin/password_expire/test', methods=['POST'])
@admin_required
@permission_required('password_policy')
def password_expire_test():
    """给单个登录过的用户测试发送密码到期提醒。"""
    data = request.get_json(silent=True) or {}
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再发送测试邮件'})
    employee_id = data.get('employee_id', '').strip().lower()
    if not is_valid_employee_id(employee_id):
        return jsonify({'success': False, 'message': '工号格式不正确'})

    try:
        conn = get_ad_connection()
        expire_days = get_effective_password_max_age_days(conn)
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={ldap_escape(employee_id)}))',
            search_scope=ldap3.SUBTREE,
            attributes=[
                'sAMAccountName', 'description', 'mail', 'userAccountControl',
                'pwdLastSet', 'msDS-UserPasswordExpiryTimeComputed',
                'lastLogon', 'lastLogonTimestamp', 'logonCount'
            ]
        )
        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '用户不存在'})

        entry = conn.entries[0]
        full_name = get_entry_text(entry, 'description', employee_id)
        email = get_entry_text(entry, 'mail')
        uac = int(get_entry_text(entry, 'userAccountControl', '512') or 512)
        last_logon_dt = latest_ad_logon_datetime(entry)
        login_count = int(get_entry_text(entry, 'logonCount', '0') or 0)
        if bool(uac & 2):
            conn.unbind()
            return jsonify({'success': False, 'message': '该用户已禁用，不发送测试邮件'})
        if not email:
            conn.unbind()
            return jsonify({'success': False, 'message': '该用户没有邮箱，不发送测试邮件'})
        if not last_logon_dt and login_count <= 0:
            conn.unbind()
            return jsonify({'success': False, 'message': '该用户从未登录过，不发送测试邮件'})

        pwd_dt = ad_filetime_to_datetime(getattr(entry, 'pwdLastSet', None))
        if not pwd_dt:
            conn.unbind()
            return jsonify({'success': False, 'message': '该用户没有密码修改时间，不能计算到期日'})
        expire_at = get_user_password_expiry_datetime(entry, expire_days)
        if not expire_at:
            conn.unbind()
            return jsonify({'success': False, 'message': '未读取到该用户密码到期时间，不发送测试邮件'})
        days_left = (expire_at.date() - local_now().date()).days
        ok = send_password_expire_email(email, employee_id, full_name, expire_at, days_left)
        db.session.add(PasswordExpireReminderLog(
            employee_id=employee_id,
            full_name=full_name,
            email=email,
            pwd_last_set=pwd_dt,
            expire_at=expire_at,
            remind_days=days_left,
            success=ok,
            message='测试发送成功' if ok else '测试邮件发送失败',
            ip_address=request.remote_addr
        ))
        db.session.commit()
        conn.unbind()
        write_admin_action('测试发送密码到期提醒', employee_id, f"邮箱:{email} | 剩余天数:{days_left}", request.remote_addr)
        return jsonify({'success': ok, 'message': '测试邮件已发送' if ok else '测试邮件发送失败'})
    except Exception as e:
        app.logger.error(f"测试发送密码到期提醒失败: {e}")
        return jsonify({'success': False, 'message': '测试发送失败，请联系IT'})


@app.route('/api/admin/password_expire/logs', methods=['GET'])
@admin_required
@permission_required('password_policy')
def password_expire_logs():
    rows = PasswordExpireReminderLog.query.order_by(PasswordExpireReminderLog.created_at.desc()).limit(200).all()
    return jsonify({
        'success': True,
        'logs': [{
            'created_at': fmt_local_dt(r.created_at),
            'employee_id': r.employee_id,
            'full_name': r.full_name or '',
            'email': r.email or '',
            'expire_at': r.expire_at.strftime('%Y-%m-%d') if r.expire_at else '',
            'remind_days': r.remind_days,
            'success': bool(r.success),
            'message': r.message or ''
        } for r in rows]
    })


@app.post('/api/admin/settings/checkin')
@admin_required
@permission_required('system_settings')
def configure_checkin():
    if not is_super_admin_user():
        return jsonify(success=False, message='仅超级管理员可配置登录上报'), 403
    data = request.get_json() or {}
    if not require_yes(data):
        return jsonify(success=False, message='请确认保存设置'), 400
    try:
        config = usage.validate(data.get('settings'))
    except ValueError as exc:
        return jsonify(success=False, message=str(exc)), 400
    delta = audit.diff(audit.USAGE, checkin_settings(), config)
    set_setting('computer_usage', json.dumps(config))
    write_admin_action('登录上报设置', 'SYSTEM',
                       ('测试上报' if config['scope'] == 'test' else '域内上报') if config['enabled'] else '关闭上报',
                       request.remote_addr, changes=delta)
    return jsonify(success=True, settings=config, message='已保存，未向电脑下发脚本')


@app.post('/api/admin/settings/checkin/script')
@admin_required
@permission_required('system_settings')
def download_checkin_script():
    if not is_super_admin_user() or not request.is_json:
        return jsonify(success=False, message='仅超级管理员可下载登录脚本'), 403
    config = checkin_settings()
    if not config['enabled'] or config != request.get_json().get('settings'):
        return jsonify(success=False, message='请先启用并保存上报设置，或刷新后重试'), 409
    write_admin_action('下载登录脚本', config['computer'] or 'DOMAIN', config['scope'], request.remote_addr)
    return Response(usage.login_script(config, checkin_key(config)), mimetype='application/octet-stream',
                    headers={'Content-Disposition': 'attachment; filename="computer_logon.ps1"',
                             'Cache-Control': 'no-store'})


@app.post('/api/admin/settings/computer-rule/test')
@admin_required
@permission_required('system_settings')
def test_computer_rule():
    data = request.get_json() or {}
    try:
        rule = validate_computer_rule(data.get('rule'))
    except ValueError as exc:
        return jsonify(success=False, message=str(exc)), 400
    account = computer_name_to_employee_id(str(data.get('name', '')).strip(), rule)
    if not account:
        return jsonify(success=True, message='计算机名不符合当前规则')
    conn = None
    try:
        conn = get_ad_connection()
        names = computer_user_names(conn, rule, account)
        return jsonify(success=True, message=f"{account} · {names.get(account, '未找到对应域账号')}")
    except Exception:
        return jsonify(success=False, message='AD 查询失败，请检查域连接'), 502
    finally:
        if conn is not None:
            conn.unbind()


def gitlab_snapshot(config):
    return jsonify(success=True, configured=config is not None,
                   rows=config.accounts or [] if config else [],
                   synced_at=fmt_local_dt(config.synced_at) if config else '',
                   error=config.error if config else '')


def sync_gitlab(manual=False):
    config = db.session.get(GitLabConnection, 1)
    now = utc_now()
    if not config or (not manual and config.next_sync and config.next_sync > now):
        return
    # Gunicorn workers share one lease. A changed or removed connection invalidates an in-flight result.
    lease = now + timedelta(minutes=2)
    query = GitLabConnection.query.filter_by(id=1, token=config.token)
    if not manual:
        query = query.filter((GitLabConnection.next_sync == None) | (GitLabConnection.next_sync <= now))
    claimed = query.filter((GitLabConnection.lease_until == None) |
                           (GitLabConnection.lease_until < now)).update(
                               {'lease_until': lease}, synchronize_session=False)
    url, encrypted = config.url, config.token
    db.session.commit()
    if not claimed:
        if manual:
            raise gitlab.GitLabError('GitLab 正在同步，请稍后刷新')
        return
    conn = None
    try:
        token = gitlab.token_cipher(app.secret_key, url).decrypt(encrypted.encode()).decode()
        users = gitlab.fetch_users(url, token)
        conn = get_ad_connection()
        rows = gitlab.associate(users, directory_users(conn))
        changes = dict(accounts=rows, synced_at=utc_now(), error='')
    except gitlab.InvalidToken:
        changes = dict(error='无法解密 GitLab 令牌，请在系统设置中重新填写')
    except gitlab.GitLabError as exc:
        changes = dict(error=str(exc))
    except Exception:
        changes = dict(error='同步失败，请检查 AD 连接及账号数据')
    finally:
        if conn is not None:
            conn.unbind()
    changes.update(lease_until=None, next_sync=utc_now() + timedelta(minutes=15))
    GitLabConnection.query.filter_by(id=1, token=encrypted, lease_until=lease).update(
        changes, synchronize_session=False)
    db.session.commit()


def gitlab_sync_loop():
    while True:
        time.sleep(60)
        with app.app_context():
            try:
                sync_gitlab()
            except Exception:
                app.logger.warning('GitLab 定时同步失败')


@app.route('/api/admin/gitlab', methods=['GET', 'POST'])
@admin_required
@permission_required('view_user')
def admin_gitlab():
    if current_admin_user().role not in ('admin', 'super_admin'):
        return jsonify(success=False, message='没有 GitLab 查看权限'), 403
    if request.method == 'POST':
        if not request.is_json:
            return jsonify(success=False, message='请求格式无效'), 400
        try:
            sync_gitlab(manual=True)
        except gitlab.GitLabError as exc:
            return jsonify(success=False, message=str(exc)), 409
    return gitlab_snapshot(db.session.get(GitLabConnection, 1))


@app.post('/api/admin/settings/gitlab')
@admin_required
@permission_required('system_settings')
def configure_gitlab():
    if not is_super_admin_user():
        return jsonify(success=False, message='仅超级管理员可以配置 GitLab'), 403
    data = request.get_json() or {}
    action = data.get('action')
    if action not in ('test', 'save', 'remove') or (action != 'test' and not require_yes(data)):
        return jsonify(success=False, message='请确认 GitLab 设置'), 400
    config = db.session.get(GitLabConnection, 1)
    old_url = config.url if config else ''
    if action == 'remove':
        if config:
            db.session.delete(config)
        message = '已移除 GitLab 配置和本地同步记录'
    else:
        try:
            url = gitlab.server_url(data.get('url'))
            token = gitlab.resolve_token(app.secret_key, url, data.get('token'), config)
            gitlab.fetch_users(url, token, test=True)
        except gitlab.GitLabError as exc:
            return jsonify(success=False, message=str(exc)), 400
        if action == 'test':
            return jsonify(success=True, message='连接成功，可读取 GitLab 身份和登录字段')
        if not config:
            config = GitLabConnection(id=1)
            db.session.add(config)
        if config.url != url:
            config.accounts = config.synced_at = None
        config.url = url
        config.token = gitlab.token_cipher(app.secret_key, url).encrypt(token.encode()).decode()
        config.error = config.next_sync = config.lease_until = None
        message = 'GitLab 配置已保存'
    delta = audit.diff({'url': 'GitLab 地址'}, {'url': old_url}, {'url': url if action == 'save' else ''})
    if action == 'save' and data.get('token'):
        delta.append(dict(label='GitLab 令牌', hidden=True))
    write_admin_action('GitLab 设置', 'GitLab', message, request.remote_addr, changes=delta)
    if action == 'save':
        try:
            sync_gitlab()
        except SQLAlchemyError:
            db.session.rollback()
            return jsonify(success=False, message='配置已保存，请在 GitLab 页面重试同步')
        if config.error:
            message += '，' + config.error
    return jsonify(success=True, message=message, url=config.url if action == 'save' else '')


@app.route('/api/admin/settings/enterprise', methods=['GET', 'POST'])
@admin_required
@permission_required('system_settings')
def enterprise_settings():
    if not is_super_admin_user():
        return jsonify(success=False, message='仅超级管理员可管理企业配置'), 403
    current, versions = enterprise.snapshot()
    if request.method == 'GET':
        token = enterprise_csrf_token()
        response = jsonify(success=True, values=enterprise.public(current), versions=versions, csrf_token=token)
        response.headers['Cache-Control'] = 'no-store'
        return response
    token = session.get('enterprise_csrf')
    if not token or not secrets.compare_digest(request.headers.get('X-CSRF-Token', ''), token):
        return jsonify(success=False, message='页面已失效，请刷新重试'), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get('action') not in ('test', 'save'):
        return jsonify(success=False, message='请求格式不正确'), 400
    section = data.get('section')
    testing = data['action'] == 'test'
    if not isinstance(section, str) or section not in enterprise.SECTIONS:
        return jsonify(success=False, message='设置分组无效'), 400
    if testing and section not in ('ad', 'mail', 'dingtalk', 'gpo', 'health'):
        return jsonify(success=False, message='此分组无需连接测试'), 400
    if not testing and data.get('confirm_text') != 'YES':
        return jsonify(success=False, message='请输入 YES 确认保存'), 400
    if data.get('version') != versions.get(section, 0):
        return jsonify(success=False, message='设置已更新，请刷新后重试'), 409
    try:
        row = db.session.get(PlatformSection, section)
        values = enterprise.prepare(section, data.get('fields'), current, data.get('certificate'), testing)
        if testing:
            return jsonify(success=True, message='测试消息已发送' if section == 'health' else '连接验证通过')
        if row is None:
            row = PlatformSection(name=section)
            db.session.add(row)
        row.payload = enterprise.encode(section, values)
        db.session.flush()
        revision = row.revision
        write_admin_action('修改企业配置', section, '保存' + enterprise.LABELS[section], request.remote_addr,
                           changes=audit.enterprise_diff(current, values))
    except ValueError as exc:
        return jsonify(success=False, message=str(exc)), 400
    except (StaleDataError, IntegrityError):
        db.session.rollback()
        return jsonify(success=False, message='设置已更新，请刷新后重试'), 409
    except (OSError, SQLAlchemyError):
        db.session.rollback()
        return jsonify(success=False, message='保存失败，请检查持久化目录或数据库'), 500
    return jsonify(success=True, values=enterprise.public(values), version=revision, message='已保存')


@app.route('/api/admin/settings', methods=['GET'])
@admin_required
@permission_required('system_settings')
def admin_settings_get():
    gitlab_config = db.session.get(GitLabConnection, 1)
    return jsonify({
        'success': True,
        'settings': {
            'computer_rule': computer_rule(),
            'checkin': checkin_settings(),
            'gitlab_url': gitlab_config.url if gitlab_config else '',
            'company_name': get_setting('company_name', '企业'),
            'admin_title': get_setting('admin_title', 'IT管理后台'),
            'admin_session_minutes': get_setting('admin_session_minutes', '10'),
            'super_admin_session_minutes': get_setting('super_admin_session_minutes', '480'),
            'allow_delete_user': get_setting('allow_delete_user', 'true'),
            'security_brand': get_setting('security_brand', '企业安全提醒'),
            'security_notice': get_setting('security_notice', '为了保障公司账号安全，请及时修改密码。')
        }
    })


@app.route('/api/admin/settings', methods=['POST'])
@admin_required
@permission_required('system_settings')
def admin_settings_save():
    data = request.get_json()
    client_ip = request.remote_addr
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再保存系统设置'})
    if current_admin_user().role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以修改系统设置'})

    delta = []
    before, after = {}, {}
    if 'computer_rule' in data:
        try:
            rule = validate_computer_rule(data['computer_rule'])
        except ValueError as exc:
            return jsonify(success=False, message=str(exc)), 400
        delta.extend(audit.diff(audit.RULE, computer_rule(), rule))
        set_setting('computer_match_rule', json.dumps(rule))
    for key in ['company_name', 'admin_title', 'admin_session_minutes', 'super_admin_session_minutes', 'allow_delete_user', 'security_brand', 'security_notice']:
        if key in data:
            if key in ('company_name', 'admin_title') and not isinstance(data[key], str):
                db.session.rollback()
                return jsonify(success=False, message='公司名称和后台标题须为 1 至 100 个字符'), 400
            before[key], after[key] = get_setting(key, ''), str(data[key])
    try:
        backups.validate_system(after, validate_computer_rule)
    except ValueError as exc:
        db.session.rollback()
        return jsonify(success=False, message=str(exc)), 400
    for key, value in after.items():
        set_setting(key, value)
    delta.extend(audit.diff(audit.SYSTEM, before, after))
    write_admin_action('修改系统设置', 'SYSTEM', '更新后台系统设置', client_ip, changes=delta)
    return jsonify({'success': True, 'message': '系统设置已保存'})


@app.route('/api/admin/users', methods=['GET'])
@admin_required
@permission_required('manage_admins')
def admin_users():
    """返回后台用户列表，密码永远不返回前端。"""
    users = AdminUser.query.options(joinedload(AdminUser.dingtalk_account)).order_by(AdminUser.created_at.desc()).all()
    return jsonify({
        'success': True,
        'roles': ROLE_PERMISSIONS,
        'admins': [{
            'id': u.id,
            'username': u.username,
            'display_name': u.dingtalk_account.employee_name if u.dingtalk_account else None,
            'role': u.role,
            'permissions': user_permissions(u),
            'is_active': bool(u.is_active),
            'created_by': u.created_by or '',
            'created_at': fmt_local_dt(u.created_at)
        } for u in users]
    })


@app.route('/api/admin/users/create', methods=['POST'])
@admin_required
@permission_required('manage_admins')
def admin_user_create():
    """超级管理员创建后台子账户。"""
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    role = data.get('role', 'readonly').strip()
    requested_permissions = data.get('permissions')
    permissions = sanitized_permissions(role, permissions_for_role(role) if requested_permissions is None else requested_permissions)
    client_ip = request.remote_addr
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再创建后台用户'})

    if current_admin_user().role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以创建后台用户'})
    if not re.match(r'^[A-Za-z0-9_.-]{3,30}$', username):
        return jsonify({'success': False, 'message': '用户名只能包含字母、数字、下划线、点和横线，长度3-30位'})
    if len(password) < 8:
        return jsonify({'success': False, 'message': '后台用户密码至少8位'})
    if role == 'super_admin' or role not in ROLE_PERMISSIONS:
        return jsonify({'success': False, 'message': '角色不正确'})
    if AdminUser.query.filter_by(username=username).first():
        return jsonify({'success': False, 'message': '用户名已存在'})

    db.session.add(AdminUser(
        username=username,
        password_hash=generate_password_hash(password),
        role=role,
        permissions=','.join(permissions),
        created_by=current_admin_username()
    ))
    db.session.commit()
    write_admin_action('创建后台用户', username, f"角色:{role}", client_ip)
    return jsonify({'success': True, 'message': '后台用户已创建'})


@app.route('/api/admin/users/update', methods=['POST'])
@admin_required
@permission_required('manage_admins')
def admin_user_update():
    """超级管理员修改后台子账户。"""
    data = request.get_json()
    user_id = data.get('id')
    role = data.get('role', 'readonly').strip()
    requested_permissions = data.get('permissions')
    permissions = sanitized_permissions(role, permissions_for_role(role) if requested_permissions is None else requested_permissions)
    password = data.get('password', '').strip()
    is_active = bool(data.get('is_active', True))
    client_ip = request.remote_addr
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再修改后台用户'})

    if current_admin_user().role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以修改后台用户'})
    user = AdminUser.query.get(user_id)
    if not user:
        return jsonify({'success': False, 'message': '后台用户不存在'})
    if user.role == 'super_admin':
        return jsonify({'success': False, 'message': '超级管理员不能在用户中心修改'})
    if role == 'super_admin' or role not in ROLE_PERMISSIONS:
        return jsonify({'success': False, 'message': '角色不正确'})

    before = {key: getattr(user, key) for key in audit.ADMIN}
    user.role = role
    user.permissions = ','.join(permissions)
    user.is_active = is_active
    if password:
        if len(password) < 8:
            return jsonify({'success': False, 'message': '后台用户密码至少8位'})
        user.password_hash = generate_password_hash(password)
    delta = audit.diff(audit.ADMIN, before, {key: getattr(user, key) for key in audit.ADMIN})
    if password:
        delta.append(dict(label='后台登录密码', hidden=True))
    write_admin_action('修改后台用户', user.username, f"角色:{role} | 启用:{is_active}", client_ip, changes=delta)
    return jsonify({'success': True, 'message': '后台用户已更新'})


@app.route('/api/admin/users/delete', methods=['POST'])
@admin_required
@permission_required('manage_admins')
def admin_user_delete():
    """超级管理员删除后台子账户。"""
    data = request.get_json()
    user_id = data.get('id')
    client_ip = request.remote_addr
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再删除后台用户'})

    if current_admin_user().role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以删除后台用户'})
    user = AdminUser.query.get(user_id)
    if not user:
        return jsonify({'success': False, 'message': '后台用户不存在'})
    if user.role == 'super_admin':
        return jsonify({'success': False, 'message': '不能删除超级管理员'})

    username = user.username
    db.session.delete(user)
    db.session.commit()
    write_admin_action('删除后台用户', username, '删除子账户', client_ip)
    return jsonify({'success': True, 'message': '后台用户已删除'})


@app.route('/api/admin/sessions', methods=['GET'])
@admin_required
@permission_required('manage_admins')
def admin_sessions():
    """后台用户在线审计。"""
    now = utc_now()
    for user in AdminUser.query.all():
        if not AdminSessionAudit.query.filter_by(username=user.username).first():
            audit = AdminSessionAudit(
                username=user.username,
                role=user.role,
                ip_address='',
                is_online=False
            )
            audit.login_at = None
            audit.last_seen_at = None
            db.session.add(audit)
    db.session.commit()
    rows = AdminSessionAudit.query.order_by(AdminSessionAudit.last_seen_at.desc()).all()
    data = []
    for row in rows:
        timeout = int(get_setting('super_admin_session_minutes' if row.role == 'super_admin' else 'admin_session_minutes',
                                  480 if row.role == 'super_admin' else 10))
        online = bool(row.is_online and row.last_seen_at and now - row.last_seen_at <= timedelta(minutes=timeout))
        data.append({
            'username': row.username,
            'role': row.role,
            'ip_address': row.ip_address or '',
            'login_at': fmt_local_dt(row.login_at),
            'last_seen_at': fmt_local_dt(row.last_seen_at),
            'is_online': online
        })
    return jsonify({'success': True, 'sessions': data})


@app.route('/api/admin/approvals', methods=['GET'])
@admin_required
@permission_required('view_logs')
def admin_approvals():
    """审批中心列表。"""
    rows = PendingApproval.query.order_by(PendingApproval.created_at.desc()).limit(200).all()
    return jsonify({
        'success': True,
        'approvals': [{
            'id': r.id,
            'action': r.action,
            'target': r.target or '',
            'requested_by': r.requested_by,
            'approved_by': r.approved_by or '',
            'status': r.status,
            'message': r.message or '',
            'payload': parse_json_object(r.payload),
            'created_at': fmt_local_dt(r.created_at),
            'approved_at': fmt_local_dt(r.approved_at),
            'executed_at': fmt_local_dt(r.executed_at)
        } for r in rows]
    })


@app.route('/api/admin/approvals/approve', methods=['POST'])
@admin_required
def admin_approval_approve():
    """第二个有权限的人批准危险操作。"""
    data = request.get_json()
    approval_id = data.get('id')
    approval = PendingApproval.query.get(approval_id)
    approver = current_admin_user()
    if not approver or approver.role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以批准危险操作'})
    if not approval:
        return jsonify({'success': False, 'message': '审批记录不存在'})
    if approval.status != 'pending':
        return jsonify({'success': False, 'message': '该审批不是待审批状态'})
    if approval.requested_by == current_admin_username():
        return jsonify({'success': False, 'message': '不能审批自己发起的危险操作'})
    if not PendingApproval.query.filter_by(id=approval.id, status='pending').update(
            dict(status='approved', approved_by=current_admin_username(), approved_at=datetime.utcnow())):
        db.session.rollback()
        return jsonify(success=False, message='审批状态已变化，请刷新'), 409
    write_admin_action('审批危险操作', approval.target or approval.action, f"审批ID:{approval.id} | 动作:{approval.action}", request.remote_addr)
    return jsonify({'success': True, 'message': '审批通过，发起人可继续执行'})


@app.route('/api/admin/approvals/reject', methods=['POST'])
@admin_required
def admin_approval_reject():
    """超级管理员拒绝危险操作审批。"""
    data = request.get_json()
    approval_id = data.get('id')
    reason = (data.get('reason') or '').strip() or '未填写原因'
    approval = PendingApproval.query.get(approval_id)
    approver = current_admin_user()
    if not approver or approver.role != 'super_admin':
        return jsonify({'success': False, 'message': '只有超级管理员可以拒绝危险操作'})
    if not approval:
        return jsonify({'success': False, 'message': '审批记录不存在'})
    if approval.status != 'pending':
        return jsonify({'success': False, 'message': '该审批不是待审批状态'})
    if approval.requested_by == current_admin_username():
        return jsonify({'success': False, 'message': '不能拒绝自己发起的危险操作'})
    if not PendingApproval.query.filter_by(id=approval.id, status='pending').update(
            dict(status='rejected', approved_by=current_admin_username(), approved_at=datetime.utcnow(),
                 message=f"{approval.message or ''} | 拒绝原因:{reason}")):
        db.session.rollback()
        return jsonify(success=False, message='审批状态已变化，请刷新'), 409
    write_admin_action('拒绝危险操作', approval.target or approval.action, f"审批ID:{approval.id} | 动作:{approval.action} | 原因:{reason}", request.remote_addr)
    return jsonify({'success': True, 'message': '审批已拒绝'})


@app.route('/api/admin/export/ad_users', methods=['GET'])
@admin_required
@permission_required('view_user')
def admin_export_ad_users():
    """导出AD用户CSV，Excel可直接打开。"""
    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=employee_filter(),
            search_scope=ldap3.SUBTREE,
            attributes=['sAMAccountName', 'description', 'department', 'mail', 'userAccountControl', 'logonCount', 'lastLogon', 'lastLogonTimestamp', 'pwdLastSet']
        )
        lines = ['工号,姓名,部门,邮箱,状态,累计登录,最后登录,密码最后修改']
        for entry in conn.entries:
            uac = int(get_entry_text(entry, 'userAccountControl', '512') or 512)
            status = '已禁用' if bool(uac & 2) else '正常'
            cells = [
                get_entry_text(entry, 'sAMAccountName'),
                get_entry_text(entry, 'description'),
                get_entry_text(entry, 'department'),
                get_entry_text(entry, 'mail'),
                status,
                get_entry_text(entry, 'logonCount', '0'),
                (latest_ad_logon_datetime(entry).strftime('%Y-%m-%d %H:%M:%S') if latest_ad_logon_datetime(entry) else '从未登录'),
                ad_filetime_to_str(getattr(entry, 'pwdLastSet', None)) or ''
            ]
            lines.append(','.join('"' + str(c).replace('"', '""') + '"' for c in cells))
        conn.unbind()
        body = '\ufeff' + '\n'.join(lines)
        write_admin_action('导出AD用户', 'ALL', '导出CSV', request.remote_addr)
        return Response(body, mimetype='text/csv; charset=utf-8',
                        headers={'Content-Disposition': 'attachment; filename=ad_users.csv'})
    except Exception as e:
        app.logger.error(f"导出AD用户失败: {e}")
        return jsonify({'success': False, 'message': '导出失败，请联系IT'})


def recycle_list_rows(rows, automatic=False):
    # AD has no reliable "deleted by" field. Show only a unique nearby platform audit as a reference.
    rows.sort(key=lambda r: r['changed'] or datetime.min, reverse=True)
    dates = [r['changed'] for r in rows if r['changed']]
    actions = {}
    if dates:
        logs = AdminActionLog.query.filter(
            AdminActionLog.action.in_(['删除账号', '批量删除用户', '删除计算机']),
            AdminActionLog.created_at.between(min(dates) - timedelta(minutes=2), max(dates) + timedelta(minutes=2)))
        for log in logs:
            if log.action == '批量删除用户' and '用户已删除并回读确认' not in (log.message or ''):
                continue
            kind = 'computer' if log.action == '删除计算机' else 'user'
            actions.setdefault((kind, (log.target_employee_id or '').lower()), []).append(log)
    for row in rows:
        changed = row.pop('changed')
        if automatic and changed and not row['blocked']:
            left = max(0, recycle.PURGE_AFTER.days - (datetime.utcnow() - changed).days)
            row['remaining'] = min(left, row['remaining']) if row.get('remaining') is not None else left
        candidates = actions.get((row['kind'], row['account'].lower()), [])
        hits = [log for log in candidates if changed and abs((log.created_at - changed).total_seconds()) <= 120]
        row['operator'] = hits[0].admin_username if len(hits) == 1 else ''
        row['deleted_at'] = fmt_local_dt(changed)
    return rows


def restore_with_audit(directory, row, dn, ticket):
    # Persist the attempt before LDAP. The same signed preview cannot be executed twice across workers.
    record = AdRestoreRecord(id=hashlib.sha256(ticket.encode()).hexdigest(), guid=row['guid'],
                             kind=row['kind'], account=row['account'], target=row['target'],
                             operator=current_admin_username())
    db.session.add(record)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        raise recycle.RecycleError('本次确认已提交，请查看恢复记录') from None
    try:
        directory.restore(row, dn)
        status, message, code = 'success', '已恢复到原位置并核对 GUID', 200
    except recycle.Unconfirmed as exc:
        status, message, code = 'unknown', str(exc), exc.status
    except recycle.RecycleError as exc:
        status, message, code = 'failed', str(exc), exc.status
    except Exception as exc:
        app.logger.error('AD 恢复结果未知：%s', type(exc).__name__)
        status, message, code = 'unknown', '无法确认恢复结果，请先核实原位置', 503
    record.status, record.message = status, message
    action = '恢复AD用户' if row['kind'] == 'user' else '恢复AD计算机'
    write_admin_action(action, row['account'][:20], f"{message} | GUID:{row['guid']}", request.remote_addr)
    return precreate_response({'success': status == 'success', 'message': message, 'status': status}, code)


def purge_domain():
    return hashlib.sha256(runtime()['AD_BASE_DN'].strip().lower().encode()).hexdigest()


def auto_purge_enabled():
    domain = get_setting('ad_purge_domain', '')
    return bool(domain and domain == purge_domain())


def purge_allowed():
    return get_setting('allow_delete_user', 'true') == 'true' and has_permission('delete_user')


def purge_preview(directory, data, signer, identity):
    targets = data.get('targets')
    kind = data.get('kind')
    if (set(data) != {'targets', 'kind'} or kind not in ('user', 'computer')
            or not isinstance(targets, list) or not 1 <= len(targets) <= 50000):
        raise recycle.RecycleError('请选择需要永久删除的对象', 400)
    available = {r['guid']: r for r in directory.list_deleted() if r['kind'] == kind and not r['blocked']}
    selected = []
    for target in targets:
        if not isinstance(target, dict) or not isinstance(target.get('guid'), str):
            raise recycle.RecycleError('无效的对象标识', 400)
        row = available.pop(target['guid'], None)
        if not row or not row['account'] or row['revision'] != target.get('revision'):
            raise recycle.RecycleError('名单已变化或包含受保护对象，请刷新后重新确认')
        selected.append({k: row[k] for k in ('guid', 'revision', 'kind', 'account', 'name')})
    confirm = selected[0]['account'] if len(selected) == 1 else f'永久删除 {len(selected)}'
    batch = secrets.token_hex(12)
    # Each signed chunk is independently verifiable, without sending the full list on every request.
    tickets = [signer.dumps([identity, batch, confirm, selected[i:i+10]]) for i in range(0, len(selected), 10)]
    return precreate_response(dict(success=True, tickets=tickets, confirm=confirm, rows=selected))


def purge_with_audit(directory, row, batch, automatic=False):
    operator = 'system-auto' if automatic else current_admin_username()
    ip = 'scheduler' if automatic else request.remote_addr
    kind = '用户' if row['kind'] == 'user' else '计算机'
    action = ('自动' if automatic else '') + '永久删除AD' + kind
    target = row['account']
    detail = f"GUID:{row['guid']} | 批次:{batch} | {target} | {row['name']}"
    log = AdminActionLog(action=action, admin_username=operator, target_employee_id=target[:20],
                         message=('已提交，待核实 | ' + detail)[:300], ip_address=ip)
    db.session.add(log)
    db.session.flush()
    claim = AdPurgeClaim(id=hashlib.sha256((batch + row['revision']).encode()).hexdigest(),
                         revision=row['revision'], log_id=log.id)
    db.session.add(claim)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        raise recycle.RecycleError('该对象已有永久删除请求，请核对日志中心') from None
    try:
        directory.purge(row, automatic)
        status, message = 'success', '已永久删除并回读确认'
    except recycle.Unconfirmed as exc:
        status, message = 'unknown', str(exc)
    except recycle.RecycleError as exc:
        status, message = 'failed', str(exc)
        claim.revision = None  # A definite rejection may be retried after a new confirmation.
    except Exception as exc:
        app.logger.error('回收站永久删除结果未知：%s', type(exc).__name__)
        status, message = 'unknown', '结果待核实，请勿重复提交'
    log.message = (message + ' | ' + detail)[:300]
    db.session.commit()
    admin_logger.warning('%s | 操作人:%s | %s | IP:%s', action, operator, log.message, ip)
    return dict(account=target, status=status, message=message)


@app.post('/api/admin/recycle-bin/purge-preview')
@app.post('/api/admin/recycle-bin/purge')
@app.post('/api/admin/recycle-bin/auto-purge')
@limiter.limit('90 per minute')
@admin_required
def admin_purge():
    operation = request.path.rsplit('/', 1)[-1]
    csrf = session.get('recycle_csrf', '')
    if (not is_super_admin_user() or not csrf or
            not secrets.compare_digest(csrf.encode(), request.headers.get('X-CSRF-Token', '').encode())):
        return precreate_response(dict(success=False, message='权限或页面校验失败，请刷新'), 403)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return precreate_response(dict(success=False, message='请求格式不正确'), 400)
    try:
        if operation == 'auto-purge':
            enabled = data.get('enabled')
            if (type(enabled) is not bool or set(data) != {'enabled', 'confirm_text'} or
                    data['confirm_text'] != ('开启30天清理' if enabled else '关闭30天清理')):
                raise recycle.RecycleError('请核对自动清理设置', 400)
            if enabled:
                if not purge_allowed():
                    raise recycle.RecycleError('当前不允许删除', 403)
                with recycle.open_bin(runtime(), is_infra_computer) as directory:
                    if not directory.enabled:
                        raise recycle.RecycleError('未检测到已启用的 AD 回收站')
            previous = bool(get_setting('ad_purge_domain', ''))
            set_setting('ad_purge_domain', purge_domain() if enabled else '')
            message = ('已开启' if enabled else '已关闭') + '满 30 天自动清理'
            write_admin_action('修改回收站设置', 'AD', message, request.remote_addr,
                               changes=audit.diff({'auto': '30 天自动清理'}, {'auto': previous}, {'auto': enabled}))
            return precreate_response(dict(success=True, message=message))
        if not purge_allowed():
            raise recycle.RecycleError('当前不允许删除', 403)
        identity = [current_admin_username(), csrf, purge_domain()]
        signer = URLSafeTimedSerializer(app.secret_key, salt='ad-purge-confirmation')
        if operation == 'purge-preview':
            with recycle.open_bin(runtime(), is_infra_computer) as directory:
                return purge_preview(directory, data, signer, identity)
        if set(data) != {'ticket', 'confirm_text'} or not isinstance(data['ticket'], str):
            raise recycle.RecycleError('请先核对永久删除名单', 400)
        owner, batch, confirm, rows = signer.loads(data['ticket'], max_age=600)
        if owner != identity or data['confirm_text'] != confirm:
            raise recycle.RecycleError('确认内容不符或会话已变更', 403)
        results = []
        with recycle.open_bin(runtime(), is_infra_computer) as directory:
            for row in rows:
                db.session.rollback()
                if not is_super_admin_user() or not purge_allowed():
                    return precreate_response(dict(success=False, results=results, message='权限已变化'), 403)
                try:
                    result = purge_with_audit(directory, row, batch)
                except recycle.RecycleError as exc:
                    return precreate_response(dict(success=False, results=results, message=str(exc)), exc.status)
                results.append(result)
                if result['status'] != 'success':
                    message = f"{result['account']}：{result['message']}"
                    code = 503 if result['status'] == 'unknown' else 409
                    return precreate_response(dict(success=False, results=results, message=message), code)
        return precreate_response(dict(success=True, results=results))
    except BadSignature:
        return precreate_response(dict(success=False, message='名单已失效，请重新预览'), 409)
    except recycle.RecycleError as exc:
        return precreate_response(dict(success=False, message=str(exc)), exc.status)
    except Exception as exc:
        db.session.rollback()
        app.logger.error('AD 回收站清理异常：%s', type(exc).__name__)
        return precreate_response(dict(success=False, message='操作中断，请核对日志中心和 AD，勿重复提交'), 503)


@app.get('/api/admin/recycle-bin')
@app.get('/api/admin/recycle-bin/history')
@app.post('/api/admin/recycle-bin/preview')
@app.post('/api/admin/recycle-bin/restore')
@limiter.limit('60 per minute')
@admin_required
def admin_recycle_bin():
    if not is_super_admin_user():
        return precreate_response({'success': False, 'message': '仅超级管理员可访问 AD 回收站'}, 403)
    operation = request.path.rsplit('/', 1)[-1]
    if operation == 'history':
        records = AdRestoreRecord.query.order_by(AdRestoreRecord.created_at.desc()).limit(500)
        return precreate_response(dict(success=True, rows=[
            dict(guid=r.guid, account=r.account, kind=r.kind, target=r.target, operator=r.operator,
                 status=r.status, message=r.message, created_at=fmt_local_dt(r.created_at)) for r in records]))
    try:
        if request.method == 'POST':
            csrf = session.get('recycle_csrf', '')
            if not csrf or not secrets.compare_digest(csrf.encode(), request.headers.get('X-CSRF-Token', '').encode()):
                raise recycle.RecycleError('页面校验失效，请刷新回收站', 403)
            data = request.get_json(silent=True)
            allowed = {'guid'} if operation == 'preview' else {'guid', 'ticket', 'confirm_text'}
            if not isinstance(data, dict) or set(data) != allowed:
                raise recycle.RecycleError('恢复请求格式不正确', 400)
            try:
                guid = str(uuid.UUID(str(data['guid'])))
            except ValueError:
                raise recycle.RecycleError('对象 GUID 无效', 400) from None
            signer = URLSafeTimedSerializer(app.secret_key, salt='ad-recycle-preview')
            if operation == 'restore':
                if data['confirm_text'] != 'YES' or not isinstance(data['ticket'], str):
                    raise recycle.RecycleError('请核对对象后输入 YES', 400)
                proof = signer.loads(data['ticket'], max_age=300)
                if proof[:3] != [current_admin_username(), csrf, guid]:
                    raise recycle.RecycleError('预览与当前对象不一致，请重新核对', 403)
        with recycle.open_bin(runtime(), is_infra_computer) as directory:
            if operation == 'recycle-bin':
                automatic = auto_purge_enabled()
                allowed = purge_allowed()
                rows = recycle_list_rows(directory.list_deleted(), automatic and allowed)
                return precreate_response(dict(success=True, enabled=directory.enabled, days=directory.days,
                    purge_allowed=allowed, auto_purge=automatic,
                    dc=directory.dc, rows=rows, csrf=session.setdefault('recycle_csrf', secrets.token_urlsafe(32))))
            row, dn, version = directory.prepare(guid)
            if operation == 'preview':
                ticket = signer.dumps([current_admin_username(), csrf, guid, version, secrets.token_hex(16)])
                return precreate_response(dict(success=True, ticket=ticket, row=recycle_list_rows([row])[0]))
            if proof[3] != version:
                raise recycle.RecycleError('对象、原位置或域控已变化，请重新预览')
            db.session.expire_all()
            if not is_super_admin_user():
                raise recycle.RecycleError('管理员权限已变化', 403)
            return restore_with_audit(directory, row, dn, data['ticket'])
    except BadSignature:
        return precreate_response(dict(success=False, message='恢复预览已失效，请重新预览'), 409)
    except recycle.RecycleError as exc:
        return precreate_response(dict(success=False, message=str(exc)), exc.status)
    except Exception as exc:
        db.session.rollback()
        app.logger.error('AD 回收站异常：%s', type(exc).__name__)
        message = '结果未确认，请先核对 AD 和恢复记录' if operation == 'restore' else '读取回收站失败，请检查域控和日志'
        return precreate_response(dict(success=False, message=message), 503)


def recent_computer_days(config, computer=None):
    today = local_now().date()
    start = today - timedelta(days=config['days'] - 1)
    query = ComputerUseDay.query.filter(ComputerUseDay.day.between(start, today),
                                       ComputerUseDay.domain == config['domain'])
    if computer:
        query = query.filter_by(computer_name=computer.upper())
    return query.order_by(ComputerUseDay.last_seen.desc()).all()


def account_panorama(account):
    """Use local evidence only: no live GitLab, mail or router requests on the AD search path."""
    admin = current_admin_user()
    result = {}
    if admin.role in ('admin', 'super_admin'):
        config = db.session.get(GitLabConnection, 1)
        result['gitlab'] = dict(configured=config is not None,
                                synced=fmt_local_dt(config.synced_at) if config else '',
                                stale=bool(config and config.error),
                                rows=[row for row in ((config.accounts or []) if config else [])
                                      if row.get('account', '').lower() == account.lower()])
    if 'view_computers' in user_permissions(admin):
        config = checkin_settings()
        today = local_now().date()
        devices = db.session.query(ComputerUseDay.computer_name, db.func.count(ComputerUseDay.day),
                                   db.func.max(ComputerUseDay.last_seen)).filter(
            ComputerUseDay.username == account.lower(), ComputerUseDay.domain == config['domain'],
            ComputerUseDay.day.between(today - timedelta(days=config['days'] - 1), today)
        ).group_by(ComputerUseDay.computer_name).order_by(db.func.max(ComputerUseDay.last_seen).desc())
        result['days'] = config['days']
        result['reported'] = [dict(name=name, days=count, last=last.strftime('%Y-%m-%d %H:%M:%S'))
                              for name, count, last in devices]
    if is_super_admin_user(admin):
        result['asset_query_available'] = False
        Delivery = account_notice_models[2]
        deliveries = Delivery.query.filter_by(mode='employee', status='submitted').filter(
            Delivery.snapshot.contains(VPN_TEMPLATE_ID),
            Delivery.snapshot.ilike('%' + account.lower().replace('_', r'\_') + '%', escape='\\')
        ).order_by(Delivery.created_at.desc())
        result['vpn_notice'] = None
        for delivery in deliveries:
            snapshot = parse_json_object(delivery.snapshot)
            if (snapshot.get('template_id') == VPN_TEMPLATE_ID
                    and (snapshot.get('employee_id') or '').lower() == account.lower()):
                result['vpn_notice'] = dict(account=snapshot.get('account', ''),
                                            sent=fmt_local_dt(delivery.created_at))
                break
    return result


def usage_report(names):
    config = checkin_settings()
    events = recent_computer_days(config)
    users = {sam.lower(): name for sam, name in names.items()}
    summary = usage.summarize(events, config, users)
    history = [dict(computer=e.computer_name, account=e.username, name=users.get(e.username, ''),
                    last=e.last_seen.strftime('%Y-%m-%d %H:%M:%S'), serial=e.serial) for e in events]
    return dict(days=config['days'], enabled=config['enabled'], scope=config['scope'],
                summary=summary, history=history)


@app.route('/api/admin/computers/stats', methods=['GET'])
@admin_required
@permission_required('view_dashboard')
def admin_computer_stats():
    """统计AD计算机登录情况。"""
    try:
        conn = get_ad_connection()
        conn.search(
            search_base=computer_search_base(),
            search_filter='(objectCategory=computer)',
            search_scope=ldap3.SUBTREE,
            attributes=[
                'cn', 'dNSHostName', 'description', 'operatingSystem',
                'userAccountControl', 'logonCount', 'lastLogon', 'lastLogonTimestamp',
                'pwdLastSet', 'whenCreated', 'whenChanged', 'distinguishedName'
            ]
        )
        computer_entries = list(conn.entries)
        rule = computer_rule()
        user_names = computer_user_names(conn, rule)
        logged = []
        today_logged = []
        past_logged = []
        never = []
        stale_computers = []
        disabled_computers = []
        disabled_count = 0
        today = local_now().date()
        inactive_days_limit = int(get_setting('computer_inactive_days', '7') or 7)
        for entry in computer_entries:
            uac = int(get_entry_text(entry, 'userAccountControl', '0') or 0)
            has_logged, login_count, last_logon_dt, last_logon = login_status_from_ad(entry)
            is_disabled = bool(uac & 2)
            name = get_entry_text(entry, 'cn')
            operating_system = get_entry_text(entry, 'operatingSystem')
            dn = get_entry_text(entry, 'distinguishedName')
            inactive_days = (today - last_logon_dt.date()).days if last_logon_dt else None
            matched_employee_id = computer_name_to_employee_id(name, rule)
            has_matching_user = matched_employee_id in user_names
            is_infra = is_infra_computer(name, operating_system, dn)
            review_reasons = []
            if not has_logged:
                review_reasons.append('无登录记录')
            elif inactive_days is not None and inactive_days >= inactive_days_limit:
                review_reasons.append(f'{inactive_days_limit}天未登录')
            if not has_matching_user:
                review_reasons.append('无对应用户')
            if is_infra:
                review_reasons = ['域控/服务器，不进入清理参考']
            action = latest_action_for_target(name, ['禁用计算机', '启用计算机', '删除计算机', '删除计算机完成'])
            row = {
                'name': name,
                'dns_host_name': get_entry_text(entry, 'dNSHostName'),
                'description': get_entry_text(entry, 'description'),
                'operating_system': operating_system,
                'status': '已禁用' if is_disabled else '正常',
                'login_status': '已登录' if has_logged else '未登录',
                'login_count': login_count,
                'last_logon': last_logon,
                'inactive_days': inactive_days,
                'inactive_label': f'{inactive_days}天' if inactive_days is not None else '无登录记录',
                'matched_employee_id': matched_employee_id,
                'matched_name': user_names.get(matched_employee_id, ''),
                'matching_user_status': matched_employee_id if has_matching_user else ('域控服务器' if is_infra else '无对应用户'),
                'has_matching_user': has_matching_user,
                'is_infra': is_infra,
                'review_reason': '；'.join(review_reasons),
                'password_last_set': ad_filetime_to_str(getattr(entry, 'pwdLastSet', None)) or '',
                'when_created': get_entry_text(entry, 'whenCreated'),
                'when_changed': get_entry_text(entry, 'whenChanged'),
                'dn': dn,
                'operator': action.admin_username if action else '',
                'action': action.action if action else '',
                'reason': action.message if action else ('AD userAccountControl 显示禁用' if is_disabled else ''),
                'action_time': fmt_local_dt(action.created_at) if action else ''
            }
            if is_disabled:
                disabled_count += 1
                disabled_computers.append(row)
            if not has_logged:
                never.append(row)
            else:
                logged.append(row)
                if last_logon_dt and last_logon_dt.date() == today:
                    today_logged.append(row)
                else:
                    past_logged.append(row)
            if review_reasons and not is_infra:
                stale_computers.append(row)
        conn.unbind()
        logged.sort(key=lambda row: (row.get('login_count') or 0, row.get('last_logon') or ''), reverse=True)
        today_logged.sort(key=lambda row: (row.get('login_count') or 0, row.get('last_logon') or ''), reverse=True)
        past_logged.sort(key=lambda row: (row.get('login_count') or 0, row.get('last_logon') or ''), reverse=True)
        never.sort(key=lambda row: row.get('name') or '')
        stale_computers.sort(key=lambda row: (row.get('inactive_days') is None, row.get('inactive_days') or 0), reverse=True)
        disabled_computers.sort(key=lambda row: row.get('name') or '')
        report = usage_report(user_names) if has_permission('view_computers') else None
        if report:
            for row in logged + never:
                summary = report['summary'].get(row['name'].upper())
                row['usage_status'] = usage.status(summary, row['matched_employee_id'] if row['has_matching_user'] else '')
        return jsonify({
            'success': True,
            'stats': {
                'usage': report,
                'total_computers': len(logged) + len(never),
                'logged_computers_count': len(logged),
                'today_logged_computers_count': len(today_logged),
                'past_logged_computers_count': len(past_logged),
                'never_login_computers_count': len(never),
                'stale_computers_count': len(stale_computers),
                'computer_inactive_days': inactive_days_limit,
                'disabled_computers_count': disabled_count,
                'logged_computers': logged,
                'today_logged_computers': today_logged,
                'past_logged_computers': past_logged,
                'never_login_computers': never,
                'stale_computers': stale_computers,
                'disabled_computers': disabled_computers
            },
            'data_source': '计算机统计来自 AD computer 对象的 logonCount、lastLogon、lastLogonTimestamp、userAccountControl、pwdLastSet；页面按中国深圳时间显示，最后登录取 lastLogon 与 lastLogonTimestamp 中较新的值。'
        })
    except Exception as e:
        app.logger.error(f"统计计算机失败: {e}")
        return jsonify({'success': False, 'message': '统计计算机失败，请联系IT'})


@app.route('/api/admin/computers/by_user', methods=['POST'])
@admin_required
@permission_required('view_user')
def admin_computers_by_user():
    """按员工工号列出关联计算机。"""
    data = request.get_json()
    employee_id = data.get('employee_id', '').strip()
    if not is_valid_ad_account_name(employee_id):
        return jsonify({'success': False, 'message': '工号格式不正确'})
    try:
        conn = get_ad_connection()
        computers = get_related_computers(conn, employee_id)
        conn.unbind()
        return jsonify({'success': True, 'computers': computers})
    except Exception as e:
        app.logger.error(f"查询关联计算机失败: {e}")
        return jsonify({'success': False, 'message': '查询关联计算机失败，请联系IT'})


@app.route('/api/admin/computers/search', methods=['POST'])
@admin_required
@permission_required('view_computers')
def admin_computer_search():
    """按计算机名精确查询单台AD计算机。"""
    data = request.get_json(silent=True) or {}
    computer_name = data.get('name', '').strip()
    if not computer_name:
        return jsonify({'success': False, 'message': '请输入计算机名'})
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', computer_name):
        return jsonify({'success': False, 'message': '计算机名格式不正确'})
    try:
        conn = get_ad_connection()
        conn.search(
            search_base=computer_search_base(),
            search_filter=f'(&(objectCategory=computer)(cn={ldap_escape(computer_name)}))',
            search_scope=ldap3.SUBTREE,
            attributes=[
                'cn', 'dNSHostName', 'description', 'operatingSystem',
                'userAccountControl', 'logonCount', 'lastLogon', 'lastLogonTimestamp',
                'pwdLastSet', 'whenCreated', 'whenChanged', 'distinguishedName'
            ]
        )
        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '未找到对应计算机'})
        entry = conn.entries[0]
        rule = computer_rule()
        account = computer_name_to_employee_id(get_entry_text(entry, 'cn'), rule)
        settings = checkin_settings()
        events = recent_computer_days(settings, computer_name)
        names = computer_user_names(conn, rule, '' if events else account) if account or events else {}
        row = build_computer_row(entry, names, rule)
        summary = usage.summarize(events, settings, {k.lower(): v for k, v in names.items()}).get(computer_name.upper())
        row['usage'] = summary
        row['usage_status'] = usage.status(summary, account if account in names else '')
        conn.unbind()
        return jsonify({'success': True, 'computer': row})
    except Exception as e:
        app.logger.error(f"查询计算机失败: {e}")
        return jsonify({'success': False, 'message': '查询计算机失败，请联系IT'})


def set_computer_disabled_state(disabled):
    data = request.get_json(silent=True) or {}
    computer_name = data.get('name', '').strip()
    computer_dn = data.get('dn', '').strip()
    if not computer_name and not computer_dn:
        return jsonify({'success': False, 'message': '缺少计算机名或DN'})
    if computer_name and not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', computer_name):
        return jsonify({'success': False, 'message': '计算机名格式不正确'})
    try:
        conn = get_ad_connection()
        if computer_dn:
            conn.search(
                search_base=computer_dn,
                search_filter='(objectClass=computer)',
                search_scope=ldap3.BASE,
                attributes=['cn', 'distinguishedName', 'operatingSystem', 'userAccountControl']
            )
        else:
            conn.search(
                search_base=computer_search_base(),
                search_filter=f'(&(objectCategory=computer)(cn={ldap_escape(computer_name)}))',
                search_scope=ldap3.SUBTREE,
                attributes=['cn', 'distinguishedName', 'operatingSystem', 'userAccountControl']
            )
        if not conn.entries:
            conn.unbind()
            return jsonify({'success': False, 'message': '计算机不存在'})
        entry = conn.entries[0]
        target_name = get_entry_text(entry, 'cn')
        target_dn = get_entry_text(entry, 'distinguishedName')
        if (conn.result.get('result') != 0 or len(conn.entries) != 1 or not target_name or not target_dn or
                (computer_name and target_name.casefold() != computer_name.casefold())):
            conn.unbind()
            return jsonify(success=False, message='无法唯一确认计算机，请刷新后重试'), 409
        if is_infra_computer(target_name, get_entry_text(entry, 'operatingSystem'), target_dn):
            conn.unbind()
            return jsonify({'success': False, 'message': '域控/服务器不允许在后台禁用或启用'})
        raw = get_entry_text(entry, 'userAccountControl')
        if not raw.isdecimal():
            conn.unbind()
            return jsonify(success=False, message='无法读取计算机状态')
        uac = int(raw)
        new_uac = (uac | 2) if disabled else (uac & ~2)
        conn.modify(target_dn, {'userAccountControl': [(ldap3.MODIFY_REPLACE, [new_uac])]})
        if conn.result['result'] == 0:
            conn.unbind()
            action = '禁用计算机' if disabled else '启用计算机'
            write_admin_action(action, target_name, f"DN:{target_dn}", request.remote_addr,
                               changes=audit.account_state(uac, disabled))
            return jsonify({'success': True, 'message': f'计算机 {target_name} 已{"禁用" if disabled else "启用"}'})
        reason = conn.result.get('description', '未知错误')
        conn.unbind()
        return jsonify({'success': False, 'message': f'操作失败：{reason}'})
    except Exception as e:
        app.logger.error(f"修改计算机状态失败: {e}")
        return jsonify({'success': False, 'message': '修改计算机状态失败，请联系IT'})


@app.route('/api/admin/computers/disable', methods=['POST'])
@admin_required
@permission_required('disable_user')
def admin_computer_disable():
    return set_computer_disabled_state(True)


@app.route('/api/admin/computers/enable', methods=['POST'])
@admin_required
@permission_required('disable_user')
def admin_computer_enable():
    return set_computer_disabled_state(False)


@app.route('/api/admin/computers/delete', methods=['POST'])
@admin_required
@permission_required('delete_user')
def admin_computer_delete():
    """删除单台AD计算机对象：必须二人审批后执行。"""
    data = request.get_json(silent=True) or {}
    if not require_yes(data):
        return jsonify({'success': False, 'message': '请输入 YES 后再删除计算机'})
    computer_name = data.get('name', '').strip()
    computer_dn = data.get('dn', '').strip()
    approval_id = data.get('approval_id')
    if not computer_name and not computer_dn:
        return jsonify({'success': False, 'message': '缺少计算机名或DN'})
    if computer_name and not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', computer_name):
        return jsonify({'success': False, 'message': '计算机名格式不正确'})

    target_label = computer_name or computer_dn
    approval = None
    if not approval_id and not is_super_admin_user():
        approval = create_pending_approval(
            '删除计算机',
            target_label,
            {'name': computer_name, 'dn': computer_dn, 'confirm_text': 'YES'},
            f'请求删除计算机 {target_label}'
        )
        write_admin_action('发起删除计算机审批', target_label, f"审批ID:{approval.id}", request.remote_addr)
        return jsonify({'success': False, 'need_approval': True, 'approval_id': approval.id,
                        'message': f'已创建审批 #{approval.id}，需要超级管理员批准后再执行'})

    if approval_id:
        approval, err = validate_approval(approval_id, '删除计算机', target_label, name=computer_name, dn=computer_dn)
        if err:
            return jsonify({'success': False, 'message': err})

    try:
        conn = get_ad_connection()
        if computer_dn:
            conn.search(
                search_base=computer_dn,
                search_filter='(objectClass=computer)',
                search_scope=ldap3.BASE,
                attributes=['cn', 'distinguishedName', 'operatingSystem']
            )
        else:
            conn.search(
                search_base=computer_search_base(),
                search_filter=f'(&(objectCategory=computer)(cn={ldap_escape(computer_name)}))',
                search_scope=ldap3.SUBTREE,
                attributes=['cn', 'distinguishedName', 'operatingSystem']
            )
        if not conn.entries:
            result = conn.result.get('result')
            conn.unbind()
            if result not in (0, 32):
                return jsonify(success=False, message='目录查询失败，无法确认计算机状态'), 503
            if not claim_approval(approval):
                return jsonify(success=False, message='审批已被执行'), 409
            if approval:
                approval.status = 'executed'
                approval.executed_at = datetime.utcnow()
            source = f"审批ID:{approval.id}" if approval else '超级管理员直接执行'
            write_admin_action('删除计算机完成', target_label, f"{source} | 计算机已不存在，视为完成", request.remote_addr)
            return jsonify(success=True, message='计算机已不存在')
        entry = conn.entries[0]
        target_dn = get_entry_text(entry, 'distinguishedName')
        target_name = get_entry_text(entry, 'cn')
        target_os = get_entry_text(entry, 'operatingSystem')
        if conn.result.get('result') != 0 or len(conn.entries) != 1 or not target_dn or not target_name:
            conn.unbind()
            return jsonify(success=False, message='无法唯一确认计算机，请刷新后重试'), 409

        if is_infra_computer(target_name, target_os, target_dn):
            conn.unbind()
            return jsonify({'success': False, 'message': '域控/服务器不允许在后台删除'})

        if computer_name and target_name.casefold() != computer_name.casefold():
            conn.unbind()
            return jsonify(success=False, message='计算机名称与目录对象不一致'), 409
        if not claim_approval(approval):
            conn.unbind()
            return jsonify(success=False, message='审批已被执行'), 409
        conn.delete(target_dn)
        if conn.result['result'] == 0:
            conn.unbind()
            if approval:
                approval.status = 'executed'
                approval.executed_at = datetime.utcnow()
            write_admin_action('删除计算机', target_name, f"DN:{target_dn}", request.remote_addr)
            return jsonify({'success': True, 'message': f'计算机 {target_name} 已删除'})
        reason = conn.result.get('description', '未知错误')
        conn.unbind()
        return jsonify({'success': False, 'message': f'删除计算机失败：{reason}'})
    except Exception as e:
        app.logger.error(f"删除计算机失败: {e}")
        return jsonify({'success': False, 'message': '删除计算机失败，请联系IT'})


def claim_health_check(day=None):
    """One shared lease for all Gunicorn workers, including manual checks."""
    now = utc_now()
    run = uuid.uuid4().hex
    if db.session.get(HealthReport, 1) is None:
        db.session.add(HealthReport(id=1))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
    query = HealthReport.query.filter_by(id=1).filter(
        or_(HealthReport.lease_until.is_(None), HealthReport.lease_until <= now))
    if day:
        query = query.filter(or_(HealthReport.daily_date.is_(None), HealthReport.daily_date < day))
    claimed = query.update(dict(run=run, lease_until=now + timedelta(minutes=5)), synchronize_session=False)
    db.session.commit()
    return run if claimed else None


def collect_health_rows(values):
    start = time.monotonic()
    db.session.execute(db.select(literal(1))).scalar_one()
    elapsed = (time.monotonic() - start) * 1000
    database = health.row('database', '平台数据库', 'ok', f'查询耗时 {elapsed:.1f} ms')
    enabled = SystemSetting.query.filter_by(key='password_reminder_enabled').first()
    auto_time = get_setting('password_reminder_auto_time', '09:00')
    latest = SchedulerJobLock.query.filter_by(job_name='password_expire_daily').order_by(
        SchedulerJobLock.run_date.desc()).first()
    reminder = health.reminder_result(local_now(), not enabled or enabled.value == 'true',
                                      auto_time if valid_hhmm(auto_time) else '09:00', latest,
                                      utc_to_local(enabled.updated_at) if enabled else None)
    git = db.session.query(GitLabConnection.url, GitLabConnection.token).filter_by(id=1).first()
    # Avoid holding a database connection while waiting for remote services.
    db.session.remove()
    return [database, *health.connections(values, enterprise.probe, git), reminder]


def run_health_check(run, day=None):
    with app.app_context():
        try:
            rows = collect_health_rows(runtime())
            report = HealthReport.query.filter_by(id=1, run=run).first()
            if not report:
                return
            config = runtime()
            previous = report.notified
            db.session.remove()
            notified, delivery_failed = health.notify(config, rows, previous)
            if delivery_failed:
                rows.append(health.row('health', '钉钉告警', 'error', '发送失败，请检查机器人和加签密钥'))
            changes = dict(items=rows, checked_at=utc_now(), notified=notified, failed=False)
        except Exception as exc:
            db.session.rollback()
            app.logger.error('系统健康检查未完成：%s', type(exc).__name__)
            changes = dict(failed=True)
        if day:
            changes['daily_date'] = day
        HealthReport.query.filter_by(id=1, run=run).update(dict(changes, run=None, lease_until=None))
        db.session.commit()


def health_loop():
    completed = None
    while True:
        time.sleep(60)
        now = local_now()
        day = now.date()
        if now.hour < 10 or completed == day:
            continue
        try:
            with app.app_context():
                report = db.session.get(HealthReport, 1)
                if report and report.daily_date == day:
                    completed = day
                    continue
                run = claim_health_check(day)
            if run:
                run_health_check(run, day)
                completed = day
        except Exception as exc:
            app.logger.error('健康检查调度失败：%s', type(exc).__name__)


@app.route('/api/admin/health', methods=['GET', 'POST'])
@limiter.limit('60 per minute', methods=['GET'])
@limiter.limit('3 per minute', methods=['POST'])
@admin_required
@permission_required('view_dashboard')
def admin_health():
    can_run = is_super_admin_user()
    if request.method == 'POST':
        expected = session.get('health_csrf')
        if not can_run or not expected or not secrets.compare_digest(
                request.headers.get('X-CSRF-Token', '').encode(), expected.encode()):
            return jsonify(success=False, message='仅超级管理员可执行，请刷新页面重试'), 403
        run = claim_health_check()
        if run:
            threading.Thread(target=run_health_check, args=(run,), daemon=True).start()
        return jsonify(success=True, running=True), 202

    report = db.session.get(HealthReport, 1)
    now = utc_now()
    active = bool(report and report.lease_until and report.lease_until > now)
    message = ''
    if report and not active:
        if report.failed or report.run:
            message = '上次检查未完成，请重新检查'
        elif report.checked_at and now - report.checked_at > timedelta(hours=26):
            message = '检查结果已过期，请重新检查'
    response = jsonify(success=True, running=active, message=message,
                       checked_at=fmt_local_dt(report.checked_at) if report else '',
                       items=report.items if report and report.items else [],
                       csrf=session.setdefault('health_csrf', secrets.token_urlsafe(32)) if can_run else '')
    response.headers['Cache-Control'] = 'no-store'
    return response


def backup_system_values():
    values = {row.key: row.value for row in SystemSetting.query.all() if backups.included(row.key)}
    values.setdefault('computer_match_rule', json.dumps(computer_rule()))
    values.setdefault('computer_usage', json.dumps(checkin_settings()))
    return values


def restore_config(backup, current, connection):
    delta = audit.diff(audit.SYSTEM, current, backup['system'])
    for key, labels in [('computer_match_rule', audit.RULE), ('computer_usage', audit.USAGE)]:
        if key in backup['system']:
            delta.extend(audit.diff(labels, json.loads(current[key]), json.loads(backup['system'][key])))
    for key, value in backup['system'].items():
        if key in backups.TOKEN_KEYS and value != current.get(key):
            label = '登录上报凭据' if key == 'client_checkin_token' else '自动提醒凭据'
            delta.append(dict(label=label, hidden=True))
        if backups.CURSOR.fullmatch(key):
            value = str(max(int(value), int(current.get(key, 0))))
        set_setting(key, value)
    for name, fields in backup.get('sections', {}).items():
        if name == 'ad':
            fields[enterprise.CERT] = ''
            with enterprise.uploaded_ca(fields, backup['ca'], testing=False):
                pass
        row = db.session.get(PlatformSection, name)
        if row is None:
            row = PlatformSection(name=name)
            db.session.add(row)
        if not row.payload or any(runtime()[key] != value for key, value in fields.items()):
            delta.extend(audit.enterprise_diff(runtime(), fields))
            row.payload = enterprise.encode(name, fields)
    git = backup.get('gitlab')
    if git:
        delta.extend(audit.diff({'url': 'GitLab 地址'}, {'url': connection.url if connection else ''}, git))
        token_cipher = gitlab.token_cipher(app.secret_key, git['url'])
        try:
            unchanged = connection and token_cipher.decrypt(connection.token.encode()).decode() == git['token']
        except InvalidToken:
            unchanged = False
        if not unchanged:
            delta.append(dict(label='GitLab 令牌', hidden=True))
        if not connection:
            connection = GitLabConnection(id=1)
            db.session.add(connection)
        connection.url = git['url']
        connection.token = token_cipher.encrypt(git['token'].encode()).decode()
        connection.accounts = connection.synced_at = connection.next_sync = None
        connection.lease_until = connection.error = None
    # Keep the audit event and every configuration update in the same commit.
    write_admin_action('恢复系统备份', 'SYSTEM', '导入旧版普通设置' if backup.get('legacy') else '导入加密系统配置',
                       request.remote_addr, changes=delta)


@app.post('/api/admin/backup/<action>')
@limiter.limit('12 per minute')
@admin_required
@permission_required('system_settings')
def admin_backup(action):
    csrf = session.get('backup_csrf')
    if (not is_super_admin_user() or not csrf or
            not secrets.compare_digest(request.headers.get('X-CSRF-Token', ''), csrf)):
        return jsonify(success=False, message='仅超级管理员可执行，请刷新页面后重试'), 403
    if action not in ('export', 'preview', 'restore') or (request.content_length or 0) > 1024 * 1024:
        return jsonify(success=False, message='备份请求无效或文件过大'), 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(success=False, message='请求格式不正确'), 400
    try:
        if action == 'export':
            current = backup_system_values()
            connection = db.session.get(GitLabConnection, 1)
            git = None
            if connection:
                git = dict(url=connection.url, token=gitlab.resolve_token(app.secret_key, connection.url, '', connection))
            payload = backups.capture(runtime(), current, git, fmt_local_dt(utc_now()))
            backups.validate(payload, validate_computer_rule)
            content = backups.encrypt(payload, data.get('password'))
            write_admin_action('导出系统备份', 'SYSTEM', '导出加密系统配置', request.remote_addr)
            response = Response(content, mimetype='application/octet-stream')
            response.headers['Content-Disposition'] = f'attachment; filename="ad-settings-{local_now():%Y%m%d-%H%M%S}.adcfg"'
            response.headers['Cache-Control'] = 'no-store'
            return response

        content = data.get('content')
        backup = backups.read(content, data.get('password'))
        backups.validate(backup, validate_computer_rule)
        if action == 'restore':
            # Read the reviewed state after decryption and hold it through the audit commit.
            db.session.rollback()
            if db.engine.dialect.name == 'sqlite':
                db.session.connection().exec_driver_sql('BEGIN IMMEDIATE')
            else:
                for model in (SystemSetting, PlatformSection, GitLabConnection):
                    model.query.with_for_update().all()
            request.environ.pop('platform.snapshot', None)
        current = backup_system_values()
        connection = db.session.get(GitLabConnection, 1)
        state = [current_admin_username(), csrf, hashlib.sha256(content.encode()).hexdigest(), current,
                 enterprise.snapshot()[1], connection.token if connection else None]
        digest = hmac.new(app.secret_key.encode(), json.dumps(state, sort_keys=True).encode(), hashlib.sha256).hexdigest()
        if action == 'preview':
            session['backup_review'] = {'digest': digest, 'time': time.time()}
            groups = backup.get('sections', {})
            return jsonify(success=True, legacy=bool(backup.get('legacy')), exported_at=backup['exported_at'],
                           company=backup['system'].get('company_name', ''), count=len(backup['system']),
                           domain=groups.get('ad', {}).get('AD_BASE_DN', ''),
                           groups=[enterprise.LABELS[name] for name in groups],
                           gitlab=bool(backup.get('gitlab')), certificate=bool(backup.get('ca')),
                           gpo_write=any(v for k, v in groups.get('gpo', {}).items() if k.endswith('_WRITE_ENABLED')))
        ticket = session.pop('backup_review', {})
        if (data.get('confirm_text') != 'YES' or not secrets.compare_digest(ticket.get('digest', ''), digest)
                or not 0 <= time.time() - ticket.get('time', 0) <= 300):
            db.session.rollback()
            return jsonify(success=False, message='配置或文件已变化，或预览已过期，请重新预览并确认'), 409
        restore_config(backup, current, connection)
        return jsonify(success=True, message='系统配置已恢复')
    except (InvalidToken, gitlab.GitLabError):
        db.session.rollback()
        return jsonify(success=False, message='凭据不可读取，请检查服务器密钥或 GitLab 配置'), 400
    except backups.BackupError as exc:
        db.session.rollback()
        return jsonify(success=False, message=str(exc)), 400
    except (ValueError, KeyError, TypeError, RecursionError):
        db.session.rollback()
        return jsonify(success=False, message='配置格式不正确，请检查备份文件和证书'), 400
    except (SQLAlchemyError, OSError):
        db.session.rollback()
        return jsonify(success=False, message='备份操作失败，原配置未更改，请检查数据库和证书目录'), 500


@app.route('/api/admin/logs', methods=['GET'])
@limiter.limit('60 per minute')
@admin_required
@permission_required('view_logs')
def admin_logs():
    """日志中心：注册、改密、管理员登录、管理员操作。"""
    operator = request.args.get('operator', '').strip()
    target = request.args.get('target', '').strip().lower()
    action_filter = request.args.get('action', '').strip()
    page = max(1, min(request.args.get('page', 1, type=int), 1000000))
    size = 50
    start_date = request.args.get('start', '').strip()
    end_date = request.args.get('end', '').strip()

    def apply_time_filter(query, model):
        if start_date:
            try:
                start_day = datetime.strptime(start_date, '%Y-%m-%d').date()
                query = query.filter(model.created_at >= local_day_start_utc(start_day))
            except ValueError:
                pass
        if end_date:
            try:
                end_day = datetime.strptime(end_date, '%Y-%m-%d').date() + timedelta(days=1)
                query = query.filter(model.created_at < local_day_start_utc(end_day))
            except ValueError:
                pass
        return query

    register_query = RegisterLog.query.filter(RegisterLog.status.in_(['success', 'failed']))
    password_query = RegisterLog.query.filter(RegisterLog.status.in_([
        'reset_success', 'reset_failed', 'admin_reset_success', 'admin_reset_failed',
        'change_success', 'change_failed', 'change_rejected', 'change_pending'
    ]))
    login_query = AdminLoginLog.query
    action_query = AdminActionLog.query

    register_query = apply_time_filter(register_query, RegisterLog)
    password_query = apply_time_filter(password_query, RegisterLog)
    login_query = apply_time_filter(login_query, AdminLoginLog)
    action_query = apply_time_filter(action_query, AdminActionLog)

    if target:
        def matches(column):
            return db.func.lower(column).contains(target, autoescape=True)
        register_query = register_query.filter(matches(RegisterLog.employee_id))
        password_query = password_query.filter(matches(RegisterLog.employee_id))
        action_query = action_query.filter(or_(matches(AdminActionLog.target_employee_id),
                                               matches(AdminActionLog.message)))
    if operator:
        login_query = login_query.filter(AdminLoginLog.admin_username == operator)
        action_query = action_query.filter(AdminActionLog.admin_username == operator)
    can_compare = is_super_admin_user()
    if action_filter == '变更对比':
        if not can_compare:
            return jsonify(success=False, message='仅超级管理员可查看变更对比'), 403
        action_query = action_query.filter(AdminActionLog.id.in_(db.select(AdminActionChange.log_id)))
    elif action_filter == '删除账号':
        # Only completed account deletions, not requests, skipped rows or recycle-bin purges.
        action_query = action_query.filter(or_(
            AdminActionLog.action == '删除账号',
            (AdminActionLog.action == '批量删除用户') &
            AdminActionLog.message.contains('用户已删除并回读确认')))
    elif action_filter:
        action_query = action_query.filter(AdminActionLog.action.contains(action_filter, autoescape=True))

    def keys(query, model, kind):
        return query.with_entities(model.id.label('log_id'), model.created_at.label('logged_at'),
                                   literal(kind).label('kind')).statement

    # Filter before paging. A login has no target and an employee event has no admin actor.
    events = [keys(action_query, AdminActionLog, 'admin')]
    if not action_filter and not target:
        events.append(keys(login_query, AdminLoginLog, 'login'))
    if not action_filter and not operator:
        events.extend([keys(register_query, RegisterLog, 'register'),
                       keys(password_query, RegisterLog, 'password')])
    stream = union_all(*events).subquery()
    keys_page = db.session.query(stream).order_by(stream.c.logged_at.desc(), stream.c.kind,
                                                 stream.c.log_id.desc()).offset((page - 1) * size).limit(size + 1).all()

    def page_rows(model, kind):
        ids = [key.log_id for key in keys_page[:size] if key.kind == kind]
        if not ids:
            return []
        return model.query.filter(model.id.in_(ids)).order_by(model.created_at.desc(), model.id.desc()).all()

    register_rows = page_rows(RegisterLog, 'register')
    password_rows = page_rows(RegisterLog, 'password')
    login_rows = page_rows(AdminLoginLog, 'login')
    action_rows = page_rows(AdminActionLog, 'admin')
    comparisons = {}
    if action_rows and can_compare:
        page_ids = [r.id for r in action_rows]
        comparisons = {c.log_id: c.items for c in AdminActionChange.query.filter(AdminActionChange.log_id.in_(page_ids))}
    operators = db.session.query(AdminActionLog.admin_username).union(
        db.session.query(AdminLoginLog.admin_username))
    fmt_dt = fmt_local_dt

    return jsonify({
        'success': True,
        'page': page, 'has_more': len(keys_page) > size,
        'operators': sorted(name for (name,) in operators if name),
        'logs': {
            'register': [{
                'created_at': fmt_dt(r.created_at),
                'employee_id': r.employee_id or '',
                'email': r.email or '',
                'status': r.status,
                'message': r.message or '',
                'ip_address': r.ip_address or ''
            } for r in register_rows],
            'password': [{
                'created_at': fmt_dt(r.created_at),
                'employee_id': r.employee_id or '',
                'email': r.email or '',
                'status': r.status,
                'message': r.message or '',
                'ip_address': r.ip_address or ''
            } for r in password_rows],
            'login': [{
                'created_at': fmt_dt(r.created_at),
                'admin_username': r.admin_username or '',
                'success': bool(r.success),
                'message': r.message or '',
                'ip_address': r.ip_address or ''
            } for r in login_rows],
            'admin': [{
                'created_at': fmt_dt(r.created_at),
                'admin_username': r.admin_username or '',
                'action': r.action or '',
                'target_employee_id': r.target_employee_id or '',
                'changes': comparisons.get(r.id, []),
                'message': r.message or '',
                'ip_address': r.ip_address or ''
            } for r in action_rows]
        }
    })


@app.route('/api/admin/stats', methods=['GET'])
@admin_required
@permission_required('view_dashboard')
def admin_stats():
    """统计AD用户总数、今天登录人数、从未登录人数、锁定/禁用人数。"""
    try:
        conn = get_ad_connection()
        conn.search(
            search_base=runtime()['AD_BASE_DN'],
            search_filter=employee_filter(),
            search_scope=ldap3.SUBTREE,
            attributes=[
                'sAMAccountName', 'description', 'department', 'userAccountControl',
                'lastLogon', 'lastLogonTimestamp', 'logonCount', 'lockoutTime'
            ]
        )

        today = local_now().date()
        total_users = 0
        today_login_users = 0
        never_login_users = 0
        locked_or_disabled_users = 0
        locked_users_count = 0
        disabled_users_count = 0
        logged_user_list = []
        today_login_user_list = []
        past_login_user_list = []
        never_login_user_list = []
        locked_or_disabled_user_list = []

        for entry in conn.entries:
            total_users += 1
            employee_id = get_entry_text(entry, 'sAMAccountName')
            full_name = get_entry_text(entry, 'description', '未填写')
            department = get_entry_text(entry, 'department', '未填写')
            uac = int(get_entry_text(entry, 'userAccountControl', '512') or 512)
            is_disabled = bool(uac & 2)
            is_locked = is_ad_lockout_value(getattr(entry, 'lockoutTime', None))
            if is_disabled:
                disabled_users_count += 1
            if is_locked:
                locked_users_count += 1
            if is_disabled or is_locked:
                locked_or_disabled_users += 1

            has_logged, login_count, last_logon_dt, last_logon = login_status_from_ad(entry)
            user_row = {
                'employee_id': employee_id,
                'full_name': full_name,
                'department': department,
                'login_count': login_count,
                'last_logon': last_logon,
                'login_status': '已登录' if has_logged else '未登录'
            }
            if is_disabled or is_locked:
                action = latest_action_for_target(employee_id, ['锁定账号', '禁用账号', '启用账号'])
                locked_or_disabled_user_list.append({
                    **user_row,
                    'account_status': '已禁用 + 已锁定' if is_disabled and is_locked else ('已禁用' if is_disabled else '已锁定'),
                    'lock_count': int(get_entry_text(entry, 'badPwdCount', '0') or 0),
                    'operator': action.admin_username if action else '',
                    'action': action.action if action else '',
                    'reason': action.message if action else ('AD lockoutTime 显示锁定' if is_locked else 'AD userAccountControl 显示禁用'),
                    'action_time': fmt_local_dt(action.created_at) if action else ''
                })
            if not has_logged:
                never_login_users += 1
                never_login_user_list.append(user_row)
            else:
                logged_user_list.append(user_row)
            if last_logon_dt and last_logon_dt.date() == today:
                today_login_users += 1
                today_login_user_list.append(user_row)
            elif has_logged:
                past_login_user_list.append(user_row)

        logged_user_list.sort(key=lambda row: (row.get('login_count') or 0, row.get('last_logon') or ''), reverse=True)
        today_login_user_list.sort(key=lambda row: (row.get('login_count') or 0, row.get('last_logon') or ''), reverse=True)
        past_login_user_list.sort(key=lambda row: (row.get('login_count') or 0, row.get('last_logon') or ''), reverse=True)
        never_login_user_list.sort(key=lambda row: row.get('employee_id') or '')
        locked_or_disabled_user_list.sort(key=lambda row: (row.get('account_status') or '', row.get('employee_id') or ''))
        conn.unbind()
        return jsonify({
            'success': True,
            'stats': {
                'total_users': total_users,
                'today_login_users': today_login_users,
                'past_login_users': max(len(logged_user_list) - today_login_users, 0),
                'never_login_users': never_login_users,
                'locked_or_disabled_users': locked_or_disabled_users,
                'locked_users_count': locked_users_count,
                'disabled_users_count': disabled_users_count,
                'logged_users': logged_user_list,
                'today_login_user_list': today_login_user_list,
                'past_login_user_list': past_login_user_list,
                'never_login_user_list': never_login_user_list,
                'locked_or_disabled_user_list': locked_or_disabled_user_list
            },
            'data_source': '用户统计来自 AD 用户对象的 logonCount、lastLogon、lastLogonTimestamp、userAccountControl、lockoutTime；页面按中国深圳时间显示，最后登录取 lastLogon 与 lastLogonTimestamp 中较新的值。'
        })
    except Exception as e:
        app.logger.error(f"管理员统计AD失败: {e}")
        return jsonify({'success': False, 'message': '统计失败，请联系IT'})


def run_recycle_cleanup(now):
    if not auto_purge_enabled() or get_setting('allow_delete_user', 'true') != 'true':
        return
    day = now.strftime('%Y-%m-%d')
    lock = acquire_scheduler_lock('ad_recycle_cleanup', day)
    if not lock:
        return
    completed = 0
    try:
        with recycle.open_bin(runtime(), is_infra_computer) as directory:
            if not directory.enabled:
                raise recycle.RecycleError('未检测到已启用的 AD 回收站')
            cutoff = datetime.utcnow() - recycle.PURGE_AFTER
            for row in directory.list_deleted():
                if row['blocked'] or not row['account'] or not row['changed'] or row['changed'] > cutoff:
                    continue
                db.session.rollback()
                if not auto_purge_enabled() or get_setting('allow_delete_user', 'true') != 'true':
                    break
                if AdPurgeClaim.query.filter_by(revision=row['revision']).first():
                    continue
                result = purge_with_audit(directory, row, 'auto-' + day, automatic=True)
                if result['status'] != 'success':
                    raise recycle.RecycleError(result['message'])
                completed += 1
        finish_scheduler_lock(lock, 'done', f'已清理 {completed} 个对象')
    except Exception as exc:
        db.session.rollback()
        error = str(exc) if isinstance(exc, recycle.RecycleError) else type(exc).__name__
        message = f'已清理 {completed} 个对象，任务停止：{error}'
        finish_scheduler_lock(lock, 'failed', message)
        write_admin_action('回收站自动清理异常', 'AD', message, 'scheduler', admin_username='system-auto')


def recycle_cleanup_loop():
    # Independent of password notifications; one daily DB lock across gunicorn workers.
    checked = None
    while True:
        time.sleep(60)
        now = local_now()
        if now.hour < 3 or checked == now.date():
            continue
        with app.app_context():
            try:
                run_recycle_cleanup(now)
                checked = now.date()
            except Exception as exc:
                app.logger.error('回收站定时任务异常：%s', type(exc).__name__)


_password_reminder_scheduler_started = False


def valid_hhmm(value):
    return bool(re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', value or ''))


def password_reminder_scheduler_loop():
    """代码内自动发送循环；多 worker 会同时检查，但数据库锁保证只有一个真正发送。"""
    last_checked_minute = ''
    while True:
        try:
            with app.app_context():
                auto_time = get_setting('password_reminder_auto_time', '09:00')
                if not valid_hhmm(auto_time):
                    auto_time = '09:00'
                now = local_now()
                current_minute = now.strftime('%Y-%m-%d %H:%M')
                if current_minute != last_checked_minute and now.strftime('%H:%M') == auto_time:
                    last_checked_minute = current_minute
                    app.logger.info(f"密码到期自动提醒到点触发: {current_minute}")
                    result = perform_password_expire_scan(
                        dry_run=False,
                        ip_address='scheduler',
                        operator='system-auto',
                        use_job_lock=True
                    )
                    app.logger.info(f"密码到期自动提醒任务结果: {result.get('message')}")
        except Exception as e:
            app.logger.error(f"密码到期自动提醒任务异常: {e}")
        time.sleep(30)


def start_password_reminder_scheduler():
    global _password_reminder_scheduler_started
    if _password_reminder_scheduler_started:
        return
    _password_reminder_scheduler_started = True
    thread = threading.Thread(target=password_reminder_scheduler_loop, daemon=True)
    thread.start()
    app.logger.info("密码到期自动提醒内置定时器已启动")


def run_password_expire_auto_once(force=False):
    """命令行自动任务入口：给 Windows 计划任务/cron 调用。"""
    with app.app_context():
        ensure_database_tables()
        result = perform_password_expire_scan(
            dry_run=False,
            ip_address='scheduler-cli',
            operator='system-auto',
            use_job_lock=not force
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result.get('success') else 1


# 电脑装机独立模块：复用后台登录，仅超级管理员可用。
from pc_deploy import register_pc_deploy

pc_deploy_blueprint = register_pc_deploy(app, current_admin_user, touch_admin_session, runtime,
                                         lambda: get_setting('company_name', '企业'))
limiter.exempt(pc_deploy_blueprint)

account_notice_blueprint = register_notifications(
    app, db, account_notice_models, current_admin_user, touch_admin_session,
    lambda: get_ad_connection(), write_admin_action, get_setting, set_setting)
limiter.exempt(account_notice_blueprint)


if __name__ == '__main__' and '--setup-code' in sys.argv:
    with app.app_context():
        if setup_available():
            print('首次登录初始化码（1 小时内有效）:', setup_signer().dumps('setup'))
        else:
            print('请使用现有管理员账号登录。')
    sys.exit(0)

if not app.testing and '--password-expire-auto-run' not in sys.argv:
    threading.Thread(target=gitlab_sync_loop, daemon=True).start()
    threading.Thread(target=recycle_cleanup_loop, daemon=True).start()
    threading.Thread(target=health_loop, daemon=True).start()

if os.environ.get('DISABLE_INTERNAL_PASSWORD_SCHEDULER', '').lower() not in ('1', 'true', 'yes'):
    start_password_reminder_scheduler()
# ============================================================
# 启动入口
# 自动创建数据库表，db文件和app.py在同一目录
# ============================================================
if __name__ == '__main__':
    if '--password-expire-auto-run' in sys.argv:
        sys.exit(run_password_expire_auto_once(force='--force' in sys.argv))

    with app.app_context():
        ensure_database_tables()
        register_logger.info("系统启动，数据库表初始化完成")
    app.run(host='0.0.0.0', port=5000, debug=False)
