"""Excel and clipboard inputs for filling missing employee profile fields."""
import csv
import re
from collections import Counter
from io import BytesIO, StringIO
from zipfile import ZipFile

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font, PatternFill


COLUMNS = {'account':'工号', 'name':'姓名', 'department':'部门', 'email':'邮箱', 'manager':'直属领导'}
ALIASES = {title:key for key, title in COLUMNS.items()}
ALIASES.update({'域账号':'account', '账号':'account', '员工工号':'account', '员工姓名':'name',
                '姓名/描述':'name', '电子邮箱':'email', '企业邮箱':'email', '直属上级':'manager'})
LIMIT = 2000


class InvalidSheet(ValueError):
    pass


def workbook(rows):
    book = Workbook()
    sheet = book.active
    sheet.title = '员工资料'
    sheet.freeze_panes = 'B2'
    sheet.append(list(COLUMNS.values()))
    for cell, width in zip(sheet[1], (22, 18, 26, 38, 20)):
        cell.font = Font(color='FFFFFF', bold=True)
        cell.fill = PatternFill('solid', fgColor='195CBC')
        sheet.column_dimensions[cell.column_letter].width = width
    for number, row in enumerate(rows, 2):
        for col, key in enumerate(COLUMNS, 1):
            cell = sheet.cell(row=number, column=col)
            cell.value = row[key]
            cell.data_type = 's'  # Directory strings, including leading '=', are never formulas.
            cell.number_format = '@'
            if key in row['missing']:
                cell.fill = PatternFill('solid', fgColor='FFF1CA')
    sheet.auto_filter.ref = sheet.dimensions
    stream = BytesIO()
    book.save(stream)
    return stream.getvalue()


def _records(lines):
    header = next(lines, ())
    columns = {}
    for i, title in enumerate(header):
        key = ALIASES.get(str(title or '').strip())
        if key:
            if key in columns:
                raise InvalidSheet(f'表头重复：{COLUMNS[key]}')
            columns[key] = i
    if 'account' not in columns or len(columns) < 2:
        raise InvalidSheet('首行需有“工号”和至少一列：姓名、部门、邮箱、直属领导')
    records = []
    for line, cells in enumerate(lines, 2):
        if line > LIMIT + 1:
            raise InvalidSheet(f'每次最多 {LIMIT} 行，请分批导入')
        row = {}
        for key, index in columns.items():
            value = cells[index] if index < len(cells) else None
            row[key] = '' if value is None else str(value).strip()
        if any(row.values()):
            records.append(dict(row, line=line))
    if not records:
        raise InvalidSheet('没有可导入的数据行')
    return records


def read_excel(content):
    stream = BytesIO(content)
    try:
        with ZipFile(stream) as archive:
            if len(archive.infolist()) > 500 or sum(x.file_size for x in archive.infolist()) > 20 * 1024**2:
                raise InvalidSheet('工作簿解压后过大，请只保留员工信息表')
        book = load_workbook(stream, read_only=True, data_only=False, keep_links=False)
        try:
            sheet = book.worksheets[0]
            # Bound sparse/malformed worksheet dimensions too.
            sheet.reset_dimensions()
            lines = sheet.iter_rows(max_col=64, max_row=LIMIT + 2)
            return _records((['=' if cell.data_type in ('f', 'e') else cell.value for cell in line]
                             for line in lines))
        finally:
            book.close()
    except InvalidSheet:
        raise
    except Exception as exc:
        raise InvalidSheet('无法读取工作簿，请使用未加密的 .xlsx 文件') from exc


def read_form(data):
    if not isinstance(data, dict):
        raise InvalidSheet('请选择文件或粘贴 Excel 数据')
    if set(data) == {'text'} and isinstance(data['text'], str):
        try:
            return _records(csv.reader(StringIO(data['text'].lstrip('\ufeff')), delimiter='\t', strict=True))
        except csv.Error as exc:
            raise InvalidSheet('粘贴内容格式错误，请连同表头一起复制') from exc
    accounts = data.get('accounts')
    if (set(data) != {'accounts', 'department', 'manager'} or not isinstance(accounts, list)
            or not 1 <= len(accounts) <= LIMIT or not all(isinstance(a, str) for a in accounts)
            or not all(isinstance(data[k], str) for k in ('department', 'manager'))):
        raise InvalidSheet(f'请选择 1 至 {LIMIT} 个账号')
    department, manager = data['department'].strip(), data['manager'].strip()
    if not department and not manager:
        raise InvalidSheet('请填写部门或直属领导')
    return [dict(account=a, line=i, department=department, manager=manager) for i, a in enumerate(accounts, 1)]


def plan(records, directory, valid_account, valid_email):
    counts = Counter(r['account'].casefold() for r in records)
    addresses = Counter(r['email'].casefold() for r in records if r.get('email'))
    occupied = {r['email'].casefold() for r in directory.values() if r['email']}
    for record in records:
        account = record['account']
        key = account.casefold()
        current = directory.get(key)
        row = dict(line=record['line'], account=account[:64], status='invalid', changes={},
                   name=current['name'] if current else '')
        if not valid_account(account):
            row['reason'] = '工号为空或格式不正确'
        elif counts[key] > 1:
            row['reason'] = '工号重复，全部跳过'
        elif not current:
            row['reason'] = '员工 OU 内未找到该工号'
        elif current['blocked']:
            row.update(status='skipped', reason=current['blocked'])
        elif (record.get('name') and current['name'] and record['name'] != current['name']):
            row['reason'] = '姓名和 AD 不一致，请核对工号'
        elif any(re.search(r'[\x00-\x1f]', value) or value.startswith('=') or len(value) > (254 if k == 'email' else 64)
                 for k, value in record.items() if k != 'line'):
            row['reason'] = '含公式、错误值、换行或超长字段，请使用纯文本'
        elif record.get('email') and not valid_email(record['email']):
            row['reason'] = '邮箱格式不正确'
        elif record.get('email') and not current['email'] and (
                addresses[record['email'].casefold()] > 1 or record['email'].casefold() in occupied):
            row['reason'] = '邮箱重复或已有其他员工使用'
        elif '；备注：' in record.get('manager', '') or record.get('manager', '').startswith(('备注：', '直属领导：')):
            row['reason'] = '直属领导只需填姓名'
        else:
            changes = {k:record[k] for k in ('name', 'department', 'email', 'manager')
                       if record.get(k) and record[k] not in ('未填写', '待分配', '预建待分配', '-')
                       and k in current['missing'] and (k != 'email' or not current[k])}
            if changes.get('name', '').casefold() == key:
                changes.pop('name')
            if changes:
                row.update(status='ready', changes=changes, reason='仅补空缺')
            else:
                row.update(status='skipped', reason='无可补全项，已有值保留')
        yield row
