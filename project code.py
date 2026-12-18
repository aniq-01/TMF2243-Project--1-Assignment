"""Employee Management System (EMS) — Combined Domain Models."""
from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import date, datetime, time, timedelta
from enum import Enum

import itertools
import re

import calendar
from calendar import monthrange
import getpass
import os

# for mfa
import uuid

# for password hashing
import hashlib 
import hmac
import secrets

#for csv export
import csv
from io import StringIO

#for pdf export
from io import BytesIO
import textwrap
import zlib

# ==============================================================================
# Enumerations
# ==============================================================================


class ShiftType(Enum):
    MORNING = "MORNING"
    AFTERNOON = "AFTERNOON"


class EmployeeStatus(Enum):
    ACTIVE = "ACTIVE"
    ON_LEAVE = "ON_LEAVE"
    SUSPENDED = "SUSPENDED"
    TERMINATED = "TERMINATED"


class AttendanceStatus(Enum):
    ON_TIME = "ON_TIME"
    LATE = "LATE"
    OVERTIME = "OVERTIME"


class LeaveType(Enum):
    ANNUAL = "ANNUAL"
    SICK = "SICK"
    UNPAID = "UNPAID"


class LeaveStatus(Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class CycleType(Enum):
    ANNUAL = "ANNUAL"
    BI_ANNUAL = "BI_ANNUAL"


class WarningType(Enum):
    VERBAL = "VERBAL"
    WRITTEN = "WRITTEN"
    FINAL = "FINAL"


class Frequency(Enum):
    WEEKLY = "WEEKLY"
    MONTHLY = "MONTHLY"


class ReportType(Enum):
    ACCOUNTING = "ACCOUNTING"
    STAFFING = "STAFFING"


# ==============================================================================
# Identity & Security Module
# ==============================================================================


class Permission:
    def __init__(self, permission_id: str, module: str, can_read: bool, can_write: bool):
        self._permission_id = permission_id
        self._module = module
        self._can_read = can_read
        self._can_write = can_write


class AccessRole:
    def __init__(self, role_id: str, role_name: str, can_read_salary: bool, can_write_salary: bool):
        self._role_id = role_id
        self._role_name = role_name
        self._can_read_salary = can_read_salary
        self._can_write_salary = can_write_salary
        self._permissions: list[Permission] = []   # grants 1..*
        self._users: list[User] = []                # assigned to 0..*

    def manage_permission(self, action: str, permission: Permission | None):
        if permission is None:
            raise ValueError("Permission is required")

        existing_index = next(
            (i for i, p in enumerate(self._permissions) if p._permission_id == permission._permission_id),
            None,
        )

        if action == "add":
            if existing_index is not None:
                raise ValueError("Permission already granted")
            self._permissions.append(permission)
        
        elif action == "update":
            if existing_index is None:
                raise ValueError("Permission not found")
            self._permissions[existing_index] = permission
        
        elif action == "remove":
            if existing_index is None:
                raise ValueError("Permission not found")
            if len(self._permissions) == 1:
                raise ValueError("A role must keep at least one permission")
            self._permissions.pop(existing_index)
        
        else:
            raise ValueError("Invalid action")

class Token(ABC):
    """Abstract base class for tokens."""

    def __init__(self, token_id: str, expiry_time: datetime, is_used: bool):
        self._token_id = token_id
        self._expiry_time = expiry_time
        self._is_used = is_used
        self._user: User | None = None              # requested by 1


class PasswordResetToken(Token):
    def send_reset_email(self):
        if self._user is None:
            raise ValueError("Token has no user")
        if self._is_used or self._expiry_time <= datetime.now():
            raise ValueError("Token is no longer valid")

        print(f"Reset code sent to {self._user._email}: {self._token_id}")


class MFAToken(Token):
    def __init__(self, token_id: str, expiry_time: datetime, is_used: bool, method: str):
        super().__init__(token_id, expiry_time, is_used)
        self._method = method
        self._attempts = 0
        self._code = ""

    def get_method(self):
        return self._method


class Audit:
    _audit_storage = {}

    def __init__(
        self,
        log_id: str,
        target_record_id: str,
        timestamp: datetime,
        ip_address: str,
        action_type: str,
        previous_value: str,
        new_value: str,
    ):
        self._log_id = log_id
        self._target_record_id = target_record_id
        self._timestamp = timestamp
        self._ip_address = ip_address
        self._action_type = action_type
        self._previous_value = previous_value
        self._new_value = new_value
        self._performed_by: User | None = None      # performed by 1

    def log_change(self):
        if self._performed_by is None:
            raise ValueError("Audit must have a user")
        if not self._log_id or not self._target_record_id or not self._action_type:
            raise ValueError("Missing audit details")
        
        if self._timestamp == None:
            self._timestamp = datetime.now()

        action = self._action_type.lower()
        if any(word in action for word in ("password", "token", "mfa")):
            self._previous_value = "[HIDDEN]"
            self._new_value = "[HIDDEN]"

        if self._log_id in Audit._audit_storage:
            raise ValueError("Audit records cannot be overwritten")

        Audit._audit_storage[self._log_id] = self
    
        self._performed_by._audit_logs.append(self)

    def view_change(self):
        user_id = self._performed_by._user_id if self._performed_by is not None else None
        return {
            "log_id": self._log_id,
            "timestamp": self._timestamp,
            "performed_by.user_id": user_id,
            "ip_address": self._ip_address,
            "action_type": self._action_type,
            "target_record_id": self._target_record_id,
            "previous_value": self._previous_value,
            "new_value": self._new_value,
        }

class User:
    def __init__(self, user_id: str, email: str, password: str):
        self._user_id = user_id
        self._email = email
        self._access_role: AccessRole | None = None  # assigned to 1
        self._tokens: list[Token] = []               # request 0..*
        self._audit_logs: list[Audit] = []           # performed by 0..*
        self._salt = secrets.token_bytes(16)
        self._password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), self._salt, 600_000
        )
        self._is_logged_in = False

    def login(self, password: str):
        computed_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), self._salt, 600_000
        )

        if not hmac.compare_digest(computed_hash, self._password_hash):
            raise ValueError("Invalid email or password")

        token = MFAToken(
            str(uuid.uuid4()),                       # token_id
            datetime.now() + timedelta(minutes=5),   # expiry_time
            False,                                   # is_used
            "email",                                 # method
        )  
        token._code = f"{secrets.randbelow(1_000_000):06d}"
        token._user = self
        self._tokens.append(token)

        print(f"Code sent to {self._email}: {token._code}")

    def logout(self):
        if self._is_logged_in == 0:
            raise ValueError("User is not logged in")
        self._is_logged_in = 0

    def forgot_password(self):
        token = PasswordResetToken(
            token_id=secrets.token_urlsafe(32),
            expiry_time=datetime.now() + timedelta(minutes=15),
            is_used=False,
        )
        token._user = self
        self._tokens.append(token)
        token.send_reset_email()


    def reset_password(self, token_id: str, new_password: str):
        token = next(
            (
                t
                for t in self._tokens
                if isinstance(t, PasswordResetToken) and t._token_id == token_id
            ),
            None,
        )

        if (
            token is None
            or token._is_used
            or token._expiry_time <= datetime.now()
        ):
            raise ValueError("Reset link is no longer valid")

        if len(new_password) < 8:
            raise ValueError("Password is too short")

        self._salt = secrets.token_bytes(16)
        self._password_hash = hashlib.pbkdf2_hmac(
            "sha256", new_password.encode(), self._salt, 600_000
        )

        token._is_used = True

    def verify_mfa(self, code:str):
        mfa_tokens = [t for t in self._tokens if isinstance(t, MFAToken)]
        token = mfa_tokens[-1] if mfa_tokens else None

        if (
            token is None
            or token._is_used
            or token._expiry_time <= datetime.now()
        ):
            raise ValueError("Code is no longer valid")

        if code != token._code:
            token._attempts += 1
            if token._attempts >= 3:
                token._is_used = True   
            raise ValueError("Incorrect code")

        token._is_used = True
        self._is_logged_in = True

class AuthorisedHRPersonnel(User):
    _employee_numbers = itertools.count(10001)
    def __init__(self, user_id: str, email: str, password: str):
        super().__init__(user_id, email, password)
        self._managed_employees: list[Employee] = []        # manages 0..*
        self._managed_departments: list[Department] = []    # manages 0..*
        self._review_cycles: list[ReviewCycle] = []         # configures 0..*
        self._reports: list[Report] = []                    # generates 0..*
 
    def create_employee_profile(self, role_type: str, details: dict, contact, address, department, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Employee" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")
        if not self._access_role._can_write_salary:
            raise PermissionError("Salary write access denied")

        # validation (all checks run before anything changes)
        roles = {"Manager": (Manager, "management_level"),
                 "Mechanic": (Mechanic, "toolset"),
                 "Attendant": (Attendant, "work_station"),
                 "Cook": (Cook, "food_safety_certification_number")}
        if role_type not in roles:
            raise ValueError("Invalid role type")
        role_class, role_field = roles[role_type]

        required = ("first_name", "last_name", "salary", "shift_type", role_field)
        if not details or any(details.get(f) in (None, "") for f in required):
            raise ValueError("Missing required employee details")
        if set(details) - set(required):
            raise ValueError("Unexpected employee details")
        if not isinstance(details["shift_type"], ShiftType):
            raise ValueError("Invalid shift type")
        salary = details["salary"]
        if not isinstance(salary, (int, float)) or salary < 0:
            raise ValueError("Salary must be a number of 0 or more")
        if contact is None or address is None or department is None:
            raise ValueError("Contact, address and department are required")

        # create
        employee = role_class(
            employee_id=f"EMP-{next(self._employee_numbers)}",
            employee_status=EmployeeStatus.ACTIVE,
            **details,
        )
        employee._managed_by = self
        contact._address = address
        employee._contact_information = contact
        department.add_employee(employee)   # needs add_employee(self, employee)
        employee._department = department
        self._managed_employees.append(employee)

        # audit
        entry = Audit(str(uuid.uuid4()), employee._employee_id, datetime.now(),
                      ip, "CREATE_EMPLOYEE", "", f"role={role_type}")
        entry._performed_by = self
        entry.log_change()
        return employee

    def update_employee_profile(self, employee, changes: dict, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Employee" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")

        # validation (all checks run before anything changes)
        if employee not in self._managed_employees:
            raise ValueError("Employee is not managed by this user")
        if not changes:
            raise ValueError("No changes given")

        editable = ("first_name", "last_name", "salary", "shift_type")
        for field, value in changes.items():
            if field not in editable:
                raise ValueError(f"{field} cannot be updated here")
            if value is None or value == "":
                raise ValueError(f"{field} cannot be empty")

        if "salary" in changes:
            if not self._access_role._can_write_salary:
                raise PermissionError("Salary write access denied")
            salary = changes["salary"]
            if not isinstance(salary, (int, float)) or salary < 0:
                raise ValueError("Salary must be a number of 0 or more")
        if "shift_type" in changes and not isinstance(changes["shift_type"], ShiftType):
            raise ValueError("Invalid shift type")

        # update and audit each changed field
        for field, new_value in changes.items():
            old_value = getattr(employee, f"_{field}")
            if old_value == new_value:
                continue
            setattr(employee, f"_{field}", new_value)

            entry = Audit(str(uuid.uuid4()), employee._employee_id, datetime.now(),
                          ip, f"UPDATE_EMPLOYEE:{field}", str(old_value),
                          str(new_value))
            entry._performed_by = self
            entry.log_change()

        return employee

    def manage_employee_status(self, employee, new_status, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Employee" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")

        # validation
        if employee not in self._managed_employees:
            raise ValueError("Employee is not managed by this user")
        if not isinstance(new_status, EmployeeStatus):
            raise ValueError("Invalid employee status")

        old_status = employee._employee_status
        if old_status == new_status:
            return employee
        if old_status == EmployeeStatus.TERMINATED:
            raise ValueError("A terminated employee's status cannot change")

        if new_status == EmployeeStatus.TERMINATED and any(
                e._supervisor is employee and e._employee_status != EmployeeStatus.TERMINATED
                for e in self._managed_employees):
            raise ValueError("Reassign this manager's team first")

        # update
        employee._employee_status = new_status
        if new_status == EmployeeStatus.TERMINATED:
            employee._shift_rosters = [
                r for r in employee._shift_rosters if r._date < date.today()
            ]

        # audit
        entry = Audit(str(uuid.uuid4()), employee._employee_id, datetime.now(),
                      ip, "CHANGE_STATUS", old_status.name, new_status.name)
        entry._performed_by = self
        entry.log_change()
        return employee

    def manage_role(self, employee, new_role_type: str, role_details: dict, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Role" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")

        # validation
        if employee not in self._managed_employees:
            raise ValueError("Employee is not managed by this user")
        if employee._employee_status == EmployeeStatus.TERMINATED:
            raise ValueError("Cannot change a terminated employee's role")

        roles = {"Manager": (Manager, "management_level"),
                 "Mechanic": (Mechanic, "toolset"),
                 "Attendant": (Attendant, "work_station"),
                 "Cook": (Cook, "food_safety_certification_number")}
        if new_role_type not in roles:
            raise ValueError("Invalid role type")
        role_class, role_field = roles[new_role_type]
        if type(employee) is role_class:
            raise ValueError("Employee already has this role")
        if (not role_details or set(role_details) != {role_field}
                or role_details[role_field] in (None, "")):
            raise ValueError(f"{new_role_type} requires only {role_field}")
        if isinstance(employee, Manager) and any(
                e._supervisor is employee
                and e._employee_status != EmployeeStatus.TERMINATED
                for e in self._managed_employees):
            raise ValueError("Reassign this manager's team first")

        # create the replacement
        replacement = role_class(
            employee._employee_id, employee._first_name, employee._last_name,
            employee._salary, employee._shift_type, employee._employee_status,
            **role_details)

        # carry over relationships
        records = ("_shift_rosters", "_attendance_records", "_leave_balances",
                   "_leave_requests", "_performance_reviews",
                   "_disciplinary_incidents")
        for name in ("_user", "_managed_by", "_contact_information",
                     "_documents", "_supervisor", "_department") + records:
            setattr(replacement, name, getattr(employee, name))

        # point existing records and the supervisor at the new object
        for name in records:
            for record in getattr(replacement, name):
                record._employee = replacement
        boss = replacement._supervisor
        if boss is not None and employee in boss._supervised_employees:
            i = boss._supervised_employees.index(employee)
            boss._supervised_employees[i] = replacement

        department = employee._department
        if department is not None:
            department.remove_employee(employee)
            department.add_employee(replacement)

        index = self._managed_employees.index(employee)
        self._managed_employees[index] = replacement

        # audit
        entry = Audit(str(uuid.uuid4()), replacement._employee_id, datetime.now(),
                      ip, "CHANGE_ROLE", type(employee).__name__, new_role_type)
        entry._performed_by = self
        entry.log_change()
        return replacement

    def manage_hierarchy(self, employee, new_department, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Department" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")

        # validation
        if employee not in self._managed_employees:
            raise ValueError("Employee is not managed by this user")
        if new_department not in self._managed_departments:
            raise ValueError("Department is not managed by this user")
        if employee._employee_status == EmployeeStatus.TERMINATED:
            raise ValueError("Cannot move a terminated employee")

        old_department = employee._department
        if old_department is new_department:
            raise ValueError("Employee is already in this department")

        # move
        if old_department is not None:
            old_department.remove_employee(employee)
        new_department.add_employee(employee)
        employee._department = new_department

        # audit
        old_name = old_department._department_name if old_department else ""
        entry = Audit(str(uuid.uuid4()), employee._employee_id, datetime.now(),
                      ip, "CHANGE_DEPARTMENT", old_name,
                      new_department._department_name)
        entry._performed_by = self
        entry.log_change()
        return employee

    def add_managed_department(self, department):
        if department not in self._managed_departments:
            department._managed_by = self
            self._managed_departments.append(department)

    def manage_documentation(self, action: str, employee, document, ip: str, expiry_date=None):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Document" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")

        # validation
        if employee not in self._managed_employees:
            raise ValueError("Employee is not managed by this user")
        if document is None:
            raise ValueError("Document is required")
        if action not in ("upload", "set_expiry", "remove"):
            raise ValueError("Invalid action")

        stored = next((d for d in employee._documents
                       if d._doc_id == document._doc_id), None)
        if action == "upload":
            if stored is not None:
                raise ValueError("Document already uploaded")
            if not (document._file_name or "").lower().endswith(
                    (".pdf", ".jpg", ".jpeg", ".png")):
                raise ValueError("Only PDF, JPG or PNG files are allowed")
        else:
            if stored is None:
                raise ValueError("Document not found")
            document = stored   # act on the copy the employee holds
        if action == "set_expiry" and expiry_date is None:
            raise ValueError("Expiry date is required")
        if (action != "remove" and expiry_date is not None
                and expiry_date < date.today()):
            raise ValueError("Expiry date cannot be in the past")

        # perform the action
        old_value = new_value = ""
        if action == "remove":
            employee._documents.remove(document)
            old_value = document._file_name
        else:
            if action == "upload":
                document.upload()
                employee._documents.append(document)
                new_value = document._file_name
            if expiry_date is not None:
                if action == "set_expiry":
                    old_value = str(document._expiry_date or "")
                    new_value = str(expiry_date)
                document.set_expiry(expiry_date)

        # audit
        entry = Audit(str(uuid.uuid4()), document._doc_id, datetime.now(),
                      ip, f"DOCUMENT_{action.upper()}", old_value, new_value)
        entry._performed_by = self
        entry.log_change()
        return document

    def designate_supervisor(self, employee, manager, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Role" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")

        # validation
        if employee not in self._managed_employees:
            raise ValueError("Employee is not managed by this user")
        if not isinstance(manager, Manager):
            raise ValueError("Supervisor must be a Manager")
        if manager not in self._managed_employees:
            raise ValueError("Supervisor is not managed by this user")
        if manager is employee:
            raise ValueError("An employee cannot supervise themselves")
        if employee._employee_status == EmployeeStatus.TERMINATED:
            raise ValueError("Cannot assign a supervisor to a terminated employee")
        if manager._employee_status != EmployeeStatus.ACTIVE:
            raise ValueError("Supervisor must be active")
        if employee._supervisor is manager:
            return employee

        # prevent circular reporting lines
        current = manager._supervisor
        while current is not None:
            if current is employee:
                raise ValueError("This would create a circular reporting line")
            current = current._supervisor

        # update
        old_supervisor = employee._supervisor
        employee._supervisor = manager
        if old_supervisor is not None and employee in old_supervisor._supervised_employees:
            old_supervisor._supervised_employees.remove(employee)
        if employee not in manager._supervised_employees:
            manager._supervised_employees.append(employee)

        # audit
        old_id = old_supervisor._employee_id if old_supervisor else ""
        entry = Audit(str(uuid.uuid4()), employee._employee_id, datetime.now(),
                      ip, "SET_SUPERVISOR", old_id, manager._employee_id)
        entry._performed_by = self
        entry.log_change()
        return employee

    def configure_review_cycle(self, cycle_type, start_date, end_date, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Performance" and p._can_write
                   for p in self._access_role._permissions):
            raise PermissionError("Write access denied")

        # validation
        if not isinstance(cycle_type, CycleType):
            raise ValueError("Invalid cycle type")
        if start_date is None or end_date is None:
            raise ValueError("Start and end dates are required")
        if end_date <= start_date:
            raise ValueError("End date must be after start date")
        if any(c._cycle_type == cycle_type
               and start_date <= c._end_date
               and end_date >= c._start_date
               for c in self._review_cycles):
            raise ValueError("This overlaps an existing review cycle")

        # create
        cycle = ReviewCycle(str(uuid.uuid4()), cycle_type, start_date, end_date)
        cycle._configured_by = self
        cycle.configure_cycle()
        self._review_cycles.append(cycle)

        # audit
        entry = Audit(str(uuid.uuid4()), cycle._cycle_id, datetime.now(),
                      ip, "CONFIGURE_REVIEW_CYCLE", "",
                      f"{cycle_type.name}: {start_date} to {end_date}")
        entry._performed_by = self
        entry.log_change()
        return cycle

    def generate_report(self, report_type, period_start, period_end, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Reporting" and p._can_read
                   for p in self._access_role._permissions):
            raise PermissionError("Read access denied")

        # validation
        if not isinstance(report_type, ReportType):
            raise ValueError("Invalid report type")
        if period_start is None or period_end is None:
            raise ValueError("Period start and end are required")
        if period_end < period_start:
            raise ValueError("Period end cannot be before period start")
        if (report_type == ReportType.ACCOUNTING
                and not self._access_role._can_read_salary):
            raise PermissionError("Salary read access denied")

        # create
        if report_type == ReportType.ACCOUNTING:
            report = AccountingReport(str(uuid.uuid4()), period_start, period_end,
                                    date.today(), 0.0, [], [])
        else:
            report = StaffingReport(str(uuid.uuid4()), period_start, period_end,
                                    date.today(), 0, 0, 0, [])
        report.generate()
        report.save()
        report._generated_by = self
        self._reports.append(report)

        # audit
        entry = Audit(str(uuid.uuid4()), report._report_id, datetime.now(),
                      ip, "GENERATE_REPORT", "",
                      f"{report_type.name}: {period_start} to {period_end}")
        entry._performed_by = self
        entry.log_change()
        return report

    def export_report(self, report, file_format: str, ip: str):
        # access check
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")
        if not any(p._module == "Reporting" and p._can_read
                   for p in self._access_role._permissions):
            raise PermissionError("Read access denied")

        # validation
        if report not in self._reports:
            raise ValueError("Report not found")
        if (isinstance(report, AccountingReport)
                and not self._access_role._can_read_salary):
            raise PermissionError("Salary read access denied")

        file_format = file_format.upper()
        if file_format not in ("PDF", "CSV"):
            raise ValueError("Unsupported export format")

        # export
        if file_format == "PDF":
            exported_file = report.export_pdf()
        else:
            exported_file = report.export_csv()

        # audit
        entry = Audit(str(uuid.uuid4()), report._report_id, datetime.now(),
                      ip, "EXPORT_REPORT", "", file_format)
        entry._performed_by = self
        entry.log_change()
        return exported_file

class SuperAdministrator(AuthorisedHRPersonnel):
    def __init__(self, user_id: str, email: str, password: str):
        super().__init__(user_id, email, password)
        self._assigned_roles: list[AccessRole] = []  # assigns 0..*

    # too much repetition, needs for new method just to shorten the code
    def _check_access(self, module: str, need: str):
        if not self._is_logged_in or self._access_role is None:
            raise PermissionError("Not authorised")

        allowed = any(
            p._module == module
            and (p._can_write if need == "write" else p._can_read)
            for p in self._access_role._permissions
        )
        if not allowed:
            raise PermissionError(f"{need.capitalize()} access denied")

    def _record(self, target_id: str, action: str, old: str, new: str, ip: str):
        entry = Audit(str(uuid.uuid4()), target_id, datetime.now(),
                      ip, action, old, new)
        entry._performed_by = self
        entry.log_change()

    def manage_access_role(self, action: str, role, ip: str, user=None):
        self._check_access("Security", "write")

        if role is None:
            raise ValueError("Role is required")

        if action == "create":
            if any(r._role_id == role._role_id or r._role_name == role._role_name
                   for r in self._assigned_roles):
                raise ValueError("Role already exists")
            if not role._permissions:
                raise ValueError("A role needs at least one permission")
            self._assigned_roles.append(role)
            self._record(role._role_id, "CREATE_ROLE", "", role._role_name, ip)

        elif action == "assign":
            if user is None:
                raise ValueError("User is required")
            if user is self:
                raise ValueError("Cannot change your own role")
            if role not in self._assigned_roles:
                raise ValueError("Role not found")
            old = user._access_role
            if old is role:
                return role
            if old is not None and user in old._users:
                old._users.remove(user)
            user._access_role = role
            role._users.append(user)
            self._record(user._user_id, "ASSIGN_ROLE",
                         old._role_name if old else "", role._role_name, ip)

        else:
            raise ValueError("Invalid action")

        return role 

    def modify_permission(self, role, action: str, permission, ip: str):
        self._check_access("Security", "write")

        if role not in self._assigned_roles:
            raise ValueError("Role not found")
        if permission is None:
            raise ValueError("Permission is required")

        def describe(p):
            return f"{p._module}: read={p._can_read}, write={p._can_write}"

        existing = next((p for p in role._permissions
                         if p._permission_id == permission._permission_id), None)
        old = describe(existing) if existing else ""

        # validates the action and makes the change
        role.manage_permission(action, permission)

        new = "" if action == "remove" else describe(permission)
        self._record(role._role_id, f"PERMISSION_{action.upper()}", old, new, ip)
        return role

    def restrict_manager_salary_access(self, role, can_read: bool, can_write: bool, ip: str):
        self._check_access("Security", "write")

        if role not in self._assigned_roles:
            raise ValueError("Role not found")
        if role._role_name != "Manager":
            raise ValueError("This only applies to the Manager role")
        if not isinstance(can_read, bool) or not isinstance(can_write, bool):
            raise ValueError("Salary access must be True or False")
        if can_write and not can_read:
            raise ValueError("Write access requires read access")

        old = f"read={role._can_read_salary}, write={role._can_write_salary}"
        new = f"read={can_read}, write={can_write}"
        if old == new:
            return role

        role._can_read_salary = can_read
        role._can_write_salary = can_write
        self._record(role._role_id, "SALARY_ACCESS", old, new, ip)
        return role

    def reset_user_password(self, user, ip: str):
        self._check_access("Security", "write")

        if not isinstance(user, User):
            raise ValueError("A valid user is required")

        # creates a single-use token and emails it to the user
        user.forgot_password()

        self._record(user._user_id, "PASSWORD_RESET", "", "", ip)

    def view_audit_log(self, user_id=None, record_id=None, start=None, end=None):  # <<views>> Audit
        self._check_access("Audit", "read")

        if start is not None and end is not None and end < start:
            raise ValueError("End date cannot be before start date")

        results = []
        for entry in Audit._audit_storage.values():
            data = entry.view_change()
            logged_on = data["timestamp"].date()

            if user_id is not None and data["performed_by.user_id"] != user_id:
                continue
            if record_id is not None and data["target_record_id"] != record_id:
                continue
            if start is not None and logged_on < start:
                continue
            if end is not None and logged_on > end:
                continue
            results.append(data)

        results.sort(key=lambda d: d["timestamp"], reverse=True)   # newest first
        return results


# ==============================================================================
# Core Employee Data Module
# ==============================================================================


class Address:
    def __init__(self, street: str, city: str, state: str, postal_code: str, country: str):
        self._street = street
        self._city = city
        self._state = state
        self._postal_code = postal_code
        self._country = country


class ContactInformation:
    def __init__(
        self,
        mobile_number: str,
        emergency_contact_number: str,
        personal_email: str,
        emergency_contact_name: str,
    ):
        self._mobile_number = mobile_number
        self._emergency_contact_number = emergency_contact_number
        self._personal_email = personal_email
        self._emergency_contact_name = emergency_contact_name
        self._address: Address | None = None        # located at 1 (composition)

    def update_information(self, changes: dict):
        contact_fields = ("mobile_number", "emergency_contact_number",
                          "personal_email", "emergency_contact_name")
        address_fields = ("street", "city", "state", "postal_code", "country")

        # validate everything before changing anything
        if not changes:
            raise ValueError("No changes given")

        for field, value in changes.items():
            if field not in contact_fields + address_fields:
                raise ValueError(f"Unknown field: {field}")
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} cannot be empty")
            if (field == "personal_email"
                    and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value.strip())):
                raise ValueError("Invalid email")
            if (field in ("mobile_number", "emergency_contact_number")
                    and not re.fullmatch(r"\+?[0-9][0-9 \-]{6,18}", value.strip())):
                raise ValueError("Invalid phone number")
            if field in address_fields and self._address is None:
                raise ValueError("No address on record")

        # apply the changes
        changed = []
        for field, value in changes.items():
            target = self._address if field in address_fields else self
            old_value = getattr(target, f"_{field}")
            new_value = value.strip()
            if old_value != new_value:
                setattr(target, f"_{field}", new_value)
                changed.append((field, old_value, new_value))

        return changed  # (field, old, new), ready for audit logging


class DocumentAlert:
    def __init__(self, alert_id: str, alert_date: date, is_sent: bool):
        self._alert_id = alert_id
        self._alert_date = alert_date
        self._is_sent = is_sent

    def set_expiry_alert(self):
        if self._alert_date is None:
            raise ValueError("Alert date is required")

        # less than 30 days left before expiry, so alert today
        if self._alert_date < date.today():
            self._alert_date = date.today()

        self._is_sent = False   # re-arm the alert

    def send_alert(self, file_name: str, expiry_date: date):
        if self._alert_date is None:
            raise ValueError("Alert date is required")

        # skip if already sent or not yet due
        if self._is_sent or date.today() < self._alert_date:
            return False

        print(f"Alert: {file_name} expires on {expiry_date}")
        self._is_sent = True
        return True


class Document:
    def __init__(self, doc_id: str, doc_type: str, file_name: str, upload_date: date, expiry_date: date):
        self._doc_id = doc_id
        self._doc_type = doc_type
        self._file_name = file_name
        self._upload_date = upload_date
        self._expiry_date = expiry_date
        self._alert: DocumentAlert | None = None    # triggers 0..1 (composition)

    def add_employee(self, employee):
        if employee is None:
            raise ValueError("Employee is required")

        # don't attach the same document twice
        if any(d._doc_id == self._doc_id for d in employee._documents):
            return False

        employee._documents.append(self)
        return True

    def set_expiry(self, expiry_date: date):
        if expiry_date is None:
            raise ValueError("Expiry date is required")
        if expiry_date < date.today():
            raise ValueError("Expiry date cannot be in the past")

        self._expiry_date = expiry_date

        # a new alert replaces any old one, due 30 days before expiry
        self._alert = DocumentAlert(
            f"ALERT-{self._doc_id}",
            expiry_date - timedelta(days=30),
            False,
        )
        self._alert.set_expiry_alert()
    
    def upload(self):
        if not (self._file_name or "").lower().endswith(
                (".pdf", ".jpg", ".jpeg", ".png")):
            raise ValueError("Only PDF, JPG or PNG files are allowed")

        # validates the date and creates the alert
        if self._expiry_date is not None:
            self.set_expiry(self._expiry_date)

        self._upload_date = date.today()

    def is_expiring_soon(self):
        if self._expiry_date is None:
            return False

        days_left = (self._expiry_date - date.today()).days
        return 0 <= days_left <= 30


class Employee(ABC):
    """Abstract base class for all employee roles."""

    def __init__(
        self,
        employee_id: str,
        first_name: str,
        last_name: str,
        salary: float,
        shift_type: ShiftType,
        employee_status: EmployeeStatus,
    ):
        self._employee_id = employee_id
        self._first_name = first_name
        self._last_name = last_name
        self._salary = salary
        self._shift_type = shift_type
        self._employee_status = employee_status

        self._user: User | None = None                               # has account 0..1
        self._managed_by: AuthorisedHRPersonnel | None = None        # managed by 1
        self._contact_information: ContactInformation | None = None  # has 1 (composition)
        self._documents: list[Document] = []                         # owns 0..* (composition)
        self._supervisor: Manager | None = None                      # supervised by 0..1
        self._department: Department | None = None                   # grouped in 1
        self._shift_rosters: list[ShiftRoster] = []                  # is scheduled in 0..*
        self._attendance_records: list[Attendance] = []              # logs 0..*
        self._leave_balances: list[LeaveBalance] = []                # has 0..*
        self._leave_requests: list[LeaveRequest] = []                # submits 0..*
        self._performance_reviews: list[PerformanceReview] = []      # evaluated in 0..*
        self._disciplinary_incidents: list[DisciplinaryIncident] = []  # subject of 0..*

    def view_profile(self, viewer):
        if viewer is None or not viewer._is_logged_in:
            raise PermissionError("Not authorised")

        role = viewer._access_role
        is_own = self._user is not None and viewer is self._user
        can_read = role is not None and any(
            p._module == "Employee" and p._can_read for p in role._permissions)
        if not is_own and not can_read:
            raise PermissionError("Read access denied")

        profile = {
            "employee_id": self._employee_id,
            "first_name": self._first_name,
            "last_name": self._last_name,
            "role": type(self).__name__,
            "shift_type": self._shift_type.value,
            "employee_status": self._employee_status.value,
            "department": (self._department._department_name
                           if self._department else None),
            "supervisor_id": (self._supervisor._employee_id
                              if self._supervisor else None),
        }

        if is_own or (role is not None and role._can_read_salary):
            profile["salary"] = self._salary

        contact = self._contact_information
        if contact is not None:
            profile["contact"] = {
                key.lstrip("_"): value
                for key, value in vars(contact).items() if key != "_address"
            }
            if contact._address is not None:
                profile["address"] = {
                    key.lstrip("_"): value
                    for key, value in vars(contact._address).items()
                }

        profile["documents"] = [
            {"file_name": d._file_name, "doc_type": d._doc_type,
             "expiry_date": d._expiry_date}
            for d in self._documents
        ]
        return profile


# ==============================================================================
# Role & Hierarchy Module
# ==============================================================================


class Department:
    def __init__(self, department_id: str, department_name: str):
        self._department_id = department_id
        self._department_name = department_name
        self._employees: list[Employee] = []                   # groups 0..*
        self._managed_by: AuthorisedHRPersonnel | None = None  # managed by 1

    def add_employee(self, employee: Employee) -> list[Employee]:
        if employee is None:
            raise ValueError("Employee is required")
        if employee not in self._employees:
            self._employees.append(employee)
        return list(self._employees)
    
    def remove_employee(self, employee: Employee) -> list[Employee]:
        if employee in self._employees:
            self._employees.remove(employee)
        return list(self._employees)

class Manager(Employee):
    def __init__(
        self,
        employee_id: str,
        first_name: str,
        last_name: str,
        salary: float,
        shift_type: ShiftType,
        employee_status: EmployeeStatus,
        management_level: str,
    ):
        super().__init__(employee_id, first_name, last_name, salary, shift_type, employee_status)
        self._management_level = management_level
        self._supervised_employees: list[Employee] = []             # supervises 0..*
        self._assigned_rosters: list[ShiftRoster] = []              # assigns 0..*
        self._coverage_alerts: list[CoverageAlert] = []             # notified by 0..*
        self._reviewed_leave_requests: list[LeaveRequest] = []      # reviews 0..*
        self._scored_reviews: list[PerformanceReview] = []          # scores 0..*
        self._logged_incidents: list[DisciplinaryIncident] = []     # logs 0..*
        self._report_schedules: list[ReportSchedule] = []           # configures 0..*

    def manage_leave(self, leave_request: LeaveRequest, action: str, **kwargs):
        if leave_request is None:
            raise ValueError("Leave request is required")
        normalized = action.strip().lower()
        if normalized == "approve":
            result = leave_request.approve(**kwargs) if hasattr(leave_request, "approve") else leave_request
        elif normalized == "reject":
            result = leave_request.reject(**kwargs) if hasattr(leave_request, "reject") else leave_request
        elif normalized == "modify":
            result = leave_request.modify(**kwargs) if hasattr(leave_request, "modify") else leave_request
        else:
            raise ValueError("Action must be 'approve', 'reject', or 'modify'")

        if leave_request not in self._reviewed_leave_requests:
            self._reviewed_leave_requests.append(leave_request)
        return result

    def manage_shift(self, roster: ShiftRoster, action: str = "manage", **kwargs):
        if roster is None:
            raise ValueError("Shift roster is required")
        normalized = action.strip().lower()
        if normalized == "validate" and hasattr(roster, "validate_shift"):
            result = roster.validate_shift(**kwargs)
        elif normalized == "check_coverage" and hasattr(roster, "check_coverage"):
            result = roster.check_coverage(**kwargs)
        elif hasattr(roster, "manage_shift"):
            result = roster.manage_shift(**kwargs)
        else:
            result = roster

        if roster not in self._assigned_rosters:
            self._assigned_rosters.append(roster)
        return result

    def log_performance(self, review: PerformanceReview, scores: dict[str, int] | None = None, comment: str | None = None):
        if review is None:
            raise ValueError("Performance review is required")
        if scores and hasattr(review, "add_score"):
            for criteria, score in scores.items():
                review.add_score(criteria, score)
        if comment is not None and hasattr(review, "_comment"):
            review._comment = comment
        if hasattr(review, "calculate_overall"):
            review.calculate_overall()
        if review not in self._scored_reviews:
            self._scored_reviews.append(review)
        return review

    def log_disciplinary_incident(self, incident: DisciplinaryIncident, **kwargs):
        if incident is None:
            raise ValueError("Disciplinary incident is required")
        if hasattr(incident, "log_incident"):
            incident.log_incident(**kwargs)
        if incident not in self._logged_incidents:
            self._logged_incidents.append(incident)
        return incident

    def schedule_report(self, schedule: ReportSchedule) -> ReportSchedule:
        if schedule is None:
            raise ValueError("Report schedule is required")
        schedule._configured_by = self
        return schedule.configure()


class Mechanic(Employee):
    def __init__(
        self,
        employee_id: str,
        first_name: str,
        last_name: str,
        salary: float,
        shift_type: ShiftType,
        employee_status: EmployeeStatus,
        toolset: str,
    ):
        super().__init__(employee_id, first_name, last_name, salary, shift_type, employee_status)
        self._toolset = toolset


class Attendant(Employee):
    def __init__(
        self,
        employee_id: str,
        first_name: str,
        last_name: str,
        salary: float,
        shift_type: ShiftType,
        employee_status: EmployeeStatus,
        work_station: str,
    ):
        super().__init__(employee_id, first_name, last_name, salary, shift_type, employee_status)
        self._work_station = work_station


class Cook(Employee):
    def __init__(
        self,
        employee_id: str,
        first_name: str,
        last_name: str,
        salary: float,
        shift_type: ShiftType,
        employee_status: EmployeeStatus,
        food_safety_certification_number: str,
    ):
        super().__init__(employee_id, first_name, last_name, salary, shift_type, employee_status)
        self._food_safety_certification_number = food_safety_certification_number

    def get_food_safety_status(self) -> dict[str, str | bool]:
        cert_num = (self._food_safety_certification_number or "").strip()
        is_certified = bool(cert_num)
        return {
            "employee_id": self._employee_id,
            "certification_number": cert_num or None,
            "is_certified": is_certified,
            "status": "CERTIFIED" if is_certified else "MISSING_CERTIFICATION",
        }


# ==============================================================================
# Shift & Schedule Module
# ==============================================================================


class Shift:
    def __init__(self, shift_id: str, shift_type: ShiftType, time_start: time, time_end: time):
        if not shift_id:
            raise ValueError("Shift ID is required")
        if not isinstance(shift_type, ShiftType):
            raise ValueError("Shift must be MORNING or AFTERNOON")
        if not isinstance(time_start, time) or not isinstance(time_end, time):
            raise ValueError("Valid shift start and end times are required")
        if time_end <= time_start:
            raise ValueError("Shift end time must be after start time")

        self._shift_id = shift_id
        self._shift_type = shift_type
        self._time_start = time_start
        self._time_end = time_end
        self._rosters: list[ShiftRoster] = []            # defines 0..*
        self._coverage_alerts: list[CoverageAlert] = []  # raised for 0..*

    def get_duration(self) -> timedelta:
        return (datetime.combine(date.today(), self._time_end)
                - datetime.combine(date.today(), self._time_start))


class ShiftRoster:
    def __init__(self, roster_id: str, roster_date: date, is_override: bool, is_unavailable: bool):
        if not roster_id or not isinstance(roster_date, date):
            raise ValueError("Roster ID and a valid roster date are required")
        self._roster_id = roster_id
        self._date = roster_date
        self._is_override = bool(is_override)
        self._is_unavailable = bool(is_unavailable)
        self._shift: Shift | None = None
        self._employee: Employee | None = None
        self._assigned_by: Manager | None = None

    def manage_shift(self, employee=None, shift=None, assigned_by=None, action="assign", other_roster=None):
        action = action.lower()

        if action == "swap":
            if (other_roster is None or other_roster is self
                    or self._employee is None or other_roster._employee is None):
                raise ValueError("Two existing rosters are required for a swap")
            if self._date != other_roster._date:
                raise ValueError("Shifts can only be swapped on the same date")
            if self._shift is None or other_roster._shift is None:
                raise ValueError("Both rosters must have assigned shifts")
            if self._is_unavailable or other_roster._is_unavailable:
                raise ValueError("Cannot swap an unavailable roster")

            old_a, old_b = self._shift, other_roster._shift
            old_override_a, old_override_b = self._is_override, other_roster._is_override
            self._shift, other_roster._shift = old_b, old_a
            self._is_override = other_roster._is_override = True
            try:
                self.validate_shift()
                other_roster.validate_shift()
            except ValueError:
                self._shift, other_roster._shift = old_a, old_b
                self._is_override, other_roster._is_override = old_override_a, old_override_b
                raise

            # keep each Shift's roster list in step
            if old_a is not old_b:
                for roster, old, new in ((self, old_a, old_b), (other_roster, old_b, old_a)):
                    if roster in old._rosters:
                        old._rosters.remove(roster)
                    new._rosters.append(roster)
            return self, other_roster

        if action not in ("assign", "override", "unavailable"):
            raise ValueError("Action must be assign, override, unavailable or swap")
        employee = employee or self._employee
        assigned_by = assigned_by or self._assigned_by
        if not isinstance(employee, Employee) or not isinstance(assigned_by, Manager):
            raise ValueError("A valid employee and manager are required")

        if action == "unavailable":
            shift = None
            self._is_unavailable = True
        else:
            if shift is None:
                raise ValueError("A shift is required")
            if self._is_unavailable:
                raise ValueError("Employee is unavailable for this roster")
            old_override = self._is_override
            self._is_override = action == "override"
            try:
                self.validate_shift(employee, shift, assigned_by)
            except ValueError:
                self._is_override = old_override
                raise

        # remove old links
        for owner, attr in ((self._employee, "_shift_rosters"),
                            (self._shift, "_rosters"),
                            (self._assigned_by, "_assigned_rosters")):
            if owner is not None and self in getattr(owner, attr):
                getattr(owner, attr).remove(self)

        # save and add new links
        self._employee, self._shift, self._assigned_by = employee, shift, assigned_by
        employee._shift_rosters.append(self)
        if shift is not None:
            shift._rosters.append(self)
        assigned_by._assigned_rosters.append(self)
        return self

    def validate_shift(self, employee=None, shift=None, assigned_by=None):
        employee = employee or self._employee
        shift = shift or self._shift
        assigned_by = assigned_by or self._assigned_by

        if employee is None or shift is None or assigned_by is None:
            raise ValueError("Employee, shift and assigning manager are required")
        if not isinstance(shift, Shift) or not isinstance(shift._shift_type, ShiftType):
            raise ValueError("Invalid shift")
        if not isinstance(employee, Employee) or not isinstance(assigned_by, Manager):
            raise ValueError("A valid employee and manager are required")
        if employee._employee_status != EmployeeStatus.ACTIVE:
            raise ValueError("Only active employees can be scheduled")
        if not self._is_override and employee._shift_type != shift._shift_type:
            raise ValueError("Shift differs from the employee's default shift; use an override")

        # one roster entry per employee per day (FR-SFT-002)
        for existing in employee._shift_rosters:
            if existing is not self and existing._date == self._date:
                raise ValueError("Employee already has a shift or is unavailable on this date")
        return True

    def check_coverage(self, required_roles=("Cook",), managers=None):  # <<create>> CoverageAlert
        if self._shift is None:
            raise ValueError("A shift is required to check coverage")
        if isinstance(required_roles, str):
            required_roles = (required_roles,)
        managers = list(managers or ([self._assigned_by] if self._assigned_by else []))
        if not managers:
            raise ValueError("At least one manager is required")

        rostered_roles = {
            type(r._employee).__name__
            for r in self._shift._rosters
            if r._date == self._date
            and not r._is_unavailable
            and r._employee is not None
            and r._employee._employee_status == EmployeeStatus.ACTIVE
        }

        alerts = []
        for role_name in required_roles:
            if role_name in rostered_roles:
                continue

            shift_type = self._shift._shift_type
            alert_id = f"ALERT-{self._date.isoformat()}-{shift_type.value}-{role_name}"
            alert = next((a for a in self._shift._coverage_alerts
                          if a._alert_id == alert_id), None)

            if alert is None:   # create it only once
                alert = CoverageAlert(
                    alert_id, self._date, shift_type, role_name,
                    f"No {role_name} is scheduled for the "
                    f"{shift_type.value.title()} shift on {self._date}.")
                alert._shift = self._shift
                alert._managers = managers
                alert.trigger_alert()
                self._shift._coverage_alerts.append(alert)

            alerts.append(alert)
        return alerts
    
    def view_shift_roster(self, roster_date=None, employees=None):
        # daily view: every roster entry for one date
        if employees is not None:
            target_date = roster_date or self._date
            rows = [
                roster.view_shift_roster()
                for employee in employees
                for roster in employee._shift_rosters
                if roster._date == target_date
            ]
            order = {"MORNING": 0, "AFTERNOON": 1, None: 2}   # unavailable last
            return sorted(rows, key=lambda row: (order[row["shift_type"]], row["employee_name"]))

        # single entry
        if self._employee is None:
            raise ValueError("Roster has no employee")

        shift = self._shift
        return {
            "roster_id": self._roster_id,
            "date": self._date,
            "employee_id": self._employee._employee_id,
            "employee_name": f"{self._employee._first_name} {self._employee._last_name}",
            "role": type(self._employee).__name__,
            "shift_id": shift._shift_id if shift else None,
            "shift_type": shift._shift_type.value if shift else None,
            "start_time": shift._time_start if shift else None,
            "end_time": shift._time_end if shift else None,
            "is_override": self._is_override,
            "is_unavailable": self._is_unavailable,
        }

    @classmethod
    def create_recurring(cls, employee, shift, assigned_by, start_date, end_date,
                         roster_id_prefix, weekdays=tuple(range(7))):
        """Create one roster per matching date. weekdays: Monday=0 to Sunday=6."""
        if (not isinstance(start_date, date) or not isinstance(end_date, date)
                or end_date < start_date):
            raise ValueError("A valid recurring date range is required")
        if not roster_id_prefix:
            raise ValueError("Roster ID prefix is required")
        if not weekdays or any(day not in range(7) for day in weekdays):
            raise ValueError("Weekdays must be between 0 (Monday) and 6 (Sunday)")

        created = []
        current = start_date
        try:
            while current <= end_date:
                if current.weekday() in weekdays:
                    roster = cls(f"{roster_id_prefix}-{current:%Y%m%d}", current, False, False)
                    roster.manage_shift(employee, shift, assigned_by)
                    created.append(roster)
                current += timedelta(days=1)
        except ValueError:
            # undo the entries already created
            for roster in created:
                employee._shift_rosters.remove(roster)
                shift._rosters.remove(roster)
                assigned_by._assigned_rosters.remove(roster)
            raise
        return created


class CoverageAlert:
    def __init__(self, alert_id: str, alert_date: date, shift_type: ShiftType, missing_role: str, message: str):
            self._alert_id = alert_id
            self._date = alert_date
            self._shift_type = shift_type
            self._missing_role = missing_role
            self._message = message
            self._shift: Shift | None = None
            self._managers: list[Manager] = []

    def trigger_alert(self):
        if not self._alert_id or not self._message:
            raise ValueError("Alert ID and message are required")
        if not self._managers:
            raise ValueError("At least one manager is required")

        for manager in self._managers:
            if self not in manager._coverage_alerts:
                manager._coverage_alerts.append(self)
        return self._message

# ==============================================================================
# Time, Attendance & Leave Module
# ==============================================================================


class Attendance:
    def __init__(
        self,
        attendance_id: str,
        attendance_date: date,
        clock_in: datetime,
        clock_out: datetime,
        working_status: AttendanceStatus,
        overtime: float,
    ):
        self._attendance_id = attendance_id
        self._date = attendance_date
        self._clock_in = clock_in
        self._clock_out = clock_out
        self._working_status = working_status
        self._overtime = overtime
        self._employee: Employee | None = None            # logged by 1
        self._shift_roster: ShiftRoster | None = None     # recorded against 0..1
        # <<create>> DisciplinaryIncident when clock-out is missing

    def clock_in(self, now: datetime):
        if self._clock_in is not None:
            raise ValueError("Already clocked in")
        self._clock_in = now
        self._date = now.date()
        self._working_status = AttendanceStatus.ON_TIME
        self.flag_late()
        print(f"You clocked in at {now:%H:%M}: {self._working_status.value}")

    def clock_out(self, now: datetime):
        if self._clock_in is None or self._clock_out is not None:
            raise ValueError("Cannot clock out")
        if now < self._clock_in:
            raise ValueError("Clock out is before clock in")
        self._clock_out = now
        self.calculate_overtime()
        print(f"You clocked out at {now:%H:%M}: {self._working_status.value}, OT: {self._overtime} h")

    def check_missing(self, incident_id: str):        #tambah + check_missing() utk attendance
        if self._clock_in is not None and self._clock_out is not None:
            return None
        incident = DisciplinaryIncident(incident_id, "Missed clock in/out", self._date, "No record of clock in or out")
        incident._employee = self._employee
        incident.log_incident()
        return incident

    def flag_late(self):
        if self._shift_roster is None:
            raise ValueError("No shift assigned")
        start = datetime.combine(self._date, self._shift_roster._shift._time_start)
        if self._clock_in > start:
            self._working_status = AttendanceStatus.LATE

    def calculate_overtime(self):
        end = datetime.combine(self._date, self._shift_roster._shift._time_end)
        hours = (self._clock_out - end).total_seconds() / 3600
        self._overtime = round(max(hours, 0), 2)
        # keep it LATE even with OT, hours still saved
        if self._overtime > 0 and self._working_status != AttendanceStatus.LATE:
            self._working_status = AttendanceStatus.OVERTIME
        return self._overtime


class LeaveBalance:
    def __init__(self, balance_id: str, accrued_days: int, used_days: int, year: int):
        self._balance_id = balance_id
        self._accrued_days = accrued_days
        self._used_days = used_days
        self._year = year
        self._employee: Employee | None = None            # owned by 1

    def check_balance(self, days: int):
        return 0 < days <= self.get_remaining()

    def deduct_days(self, days: int):
        if not self.check_balance(days):
            raise ValueError("Invalid days or not enough leave")
        self._used_days += days
        print(f"Deducted {days} day(s), {self.get_remaining()} left")
    
    def get_remaining(self):
        return self._accrued_days - self._used_days
    
    def reset_annual_days(self, accrued_days: int, year: int):
        self._accrued_days = accrued_days
        self._used_days = 0
        self._year = year
        print(f"New leave balance for {year}")


class LeaveRequest:
    def __init__(
        self,
        request_id: str,
        leave_type: LeaveType,
        start_date: date,
        end_date: date,
        status: LeaveStatus,
        submitted_date: date,
    ):
        self._request_id = request_id
        self._leave_type = leave_type
        self._start_date = start_date
        self._end_date = end_date
        self._status = status
        self._submitted_date = submitted_date
        self._employee: Employee | None = None            # submitted by 1
        self._reviewed_by: Manager | None = None          # reviewed by 1
        self._leave_balance: LeaveBalance | None = None   # <<use>> deducts days
        self._shift_rosters: list[ShiftRoster] = []       # <<use>> marks unavailable

    def submit(self):
        if self.get_day_count() <= 0:
            raise ValueError("End date must be after start date")
        self._status = LeaveStatus.PENDING
        self._submitted_date = date.today()
        self._employee._leave_requests.append(self)
        print(f"Leave {self._request_id} submitted")

    def approve(self, manager: Manager):
        if self._status != LeaveStatus.PENDING:
            raise ValueError("Request is not pending")
        self._status = LeaveStatus.APPROVED
        self._reviewed_by = manager
        for roster in self._shift_rosters:
            if self._start_date <= roster._date <= self._end_date:
                roster._is_unavailable = True
        print(f"Leave {self._request_id} approved")
    
    def reject(self, manager: Manager):
        if self._status != LeaveStatus.PENDING:
            raise ValueError("Request is not pending")
        self._status = LeaveStatus.REJECTED
        self._reviewed_by = manager
        print(f"Leave {self._request_id} rejected")
    
    def modify(self, start_date: date, end_date: date):
        if self._status != LeaveStatus.PENDING or end_date < start_date:
            raise ValueError("Cannot modify request")
        self._start_date = start_date
        self._end_date = end_date
        print(f"Leave {self._request_id} modified")
    
    def get_day_count(self):
        return (self._end_date - self._start_date).days + 1

    
class AnnualLeave(LeaveRequest):                 #tambah 1 kotak bawah Leave_Request utk inheritance
    def approve(self, manager: Manager):
        if self._status != LeaveStatus.PENDING:
            raise ValueError("Request is not pending")
        self._leave_balance.deduct_days(self.get_day_count())
        super().approve(manager)


class SickLeave(LeaveRequest):                  #tambah 1 kotak bawah Leave_Request utk inheritance
    def submit(self):
        super().submit()
        print("Don't forget your MC")


class UnpaidLeave(LeaveRequest):                 #tambah 1 kotak bawah Leave_Request utk inheritance
    def approve(self, manager: Manager):
        super().approve(manager)
        print("These days are unpaid")


# ==============================================================================
# Disciplinary & Performance Module
# ==============================================================================


class PerformanceScore:
    def __init__(self, criteria: str, score: int):
        self._criteria = criteria
        self._score = score

    def get_score(self):
        return self._score


class PerformanceReview:
    def __init__(self, review_id: str, review_date: date, overall_score: float, comment: str):
        self._review_id = review_id
        self._review_date = review_date
        self._overall_score = overall_score
        self._comment = comment
        self._scores: list[PerformanceScore] = []         # composition 1..*
        self._review_cycle: ReviewCycle | None = None     # contained in 1
        self._employee: Employee | None = None            # evaluated employee 1
        self._manager: Manager | None = None              # scored by 1

    def log_performance(self):
        if not self._scores:
            raise ValueError("Add at least one score first")
        self.calculate_overall()
        self._employee._performance_reviews.append(self)
        print(f"Saved review {self._review_id}, overall {self._overall_score}")
    
    def add_score(self, criteria: str, score: int):
        if not 0 <= score <= 100:
            raise ValueError("Score must be 0 to 100")
        self._scores.append(PerformanceScore(criteria, score))
        print(f"Added {criteria}: {score}")
    
    def calculate_overall(self):
        if not self._scores:
            raise ValueError("No scores yet")
        total = sum(s.get_score() for s in self._scores)
        self._overall_score = round(total / len(self._scores), 2)
        return self._overall_score


class ReviewCycle:
    def __init__(self, cycle_id: str, cycle_type: CycleType, start_date: date, end_date: date):
        self._cycle_id = cycle_id
        self._cycle_type = cycle_type
        self._start_date = start_date
        self._end_date = end_date
        self._reviews: list[PerformanceReview] = []               # contains 0..*
        self._configured_by: AuthorisedHRPersonnel | None = None  # configured by 1

    def configure_cycle(self, cycle_type=None, start_date=None, end_date=None):
        # use the new values if given or else keep the current ones
        cycle_type = cycle_type or self._cycle_type
        start_date = start_date or self._start_date
        end_date = end_date or self._end_date
        if end_date <= start_date:
            raise ValueError("End date must be after start date")
        self._cycle_type = cycle_type
        self._start_date = start_date
        self._end_date = end_date
        print(f"Review cycle set to {cycle_type.value}")


class Warning:
    def __init__(
        self,
        warning_id: str,
        warning_type: WarningType,
        issued_date: date,
        signed_acknowledgement_file: str,
    ):
        self._warning_id = warning_id
        self._warning_type = warning_type
        self._issued_date = issued_date
        self._signed_acknowledgement_file = signed_acknowledgement_file

    def issue_warning(self):
        print(f"{self._warning_type.value} warning issued on {self._issued_date}")

    def upload_acknowledgement(self, file_name: str):
        if not file_name:
            raise ValueError("File name required")
        self._signed_acknowledgement_file = file_name
        print(f"Acknowledgement file uploaded: {file_name}")


class DisciplinaryIncident:
    def __init__(self, incident_id: str, incident_type: str, incident_date: date, description: str):
        self._incident_id = incident_id
        self._incident_type = incident_type
        self._date = incident_date
        self._description = description
        self._warnings: list[Warning] = []                # results in 0..* (composition)
        self._employee: Employee | None = None            # subject of 1
        self._logged_by: Manager | None = None            # logged by 1

    def log_incident(self):
        if self._employee is None:
            raise ValueError("Incident needs an employee")
        self._employee._disciplinary_incidents.append(self)
        print(f"Incident {self._incident_id} logged: {self._incident_type}")


# ==============================================================================
# Reporting Module
# ==============================================================================


class Report(ABC):
    """Abstract base class for reports."""
    """Base class for generated reports. Reports are retained in in-memory storage."""

    ROLE_NAMES = ("Manager", "Mechanic", "Attendant", "Cook")
    _report_storage: dict[str, "Report"] = {}

    def __init__(self, report_id: str, period_start: date, period_end: date, generated_date: date):
        if not report_id or period_start is None or period_end is None or period_end < period_start:
            raise ValueError("Valid report ID and reporting period are required")
        self._report_id = report_id
        self._period_start = period_start
        self._period_end = period_end
        self._generated_date = generated_date
        self._generated_by: AuthorisedHRPersonnel | None = None
        self._schedule: ReportSchedule | None = None
        self._source_employees: list[Employee] | None = None
        self._report_data: dict = {}

    def _get_employees(self):
        if self._source_employees is not None:      # scheduled report: manager's team
            return list(self._source_employees)
        if self._generated_by is None:              # nobody to get employees from
            raise ValueError("Report must be linked to its generator before generation")
        return list(self._generated_by._managed_employees)   # HR report

    @abstractmethod
    def generate(self):
        """Fill self._report_data and return it."""
        raise NotImplementedError("Subclasses must implement generate()")

    def save(self):
        if not self._report_data:                       # generate() must run first
            raise ValueError("Generate the report before saving it")
        if self._report_id in Report._report_storage:   # no overwriting
            raise ValueError("A report with this ID already exists")
        Report._report_storage[self._report_id] = self
        return self

    def _format_report_text(self):
        lines = [type(self).__name__, f"Report ID: {self._report_id}",
             f"Period: {self._period_start} to {self._period_end}",
             f"Generated: {self._generated_date}"]

        def show(d):
            return ", ".join(f"{k}: {v}" for k, v in d.items())

        for key, value in self._report_data.items():
            title = key.replace("_", " ").title()
            if isinstance(value, list):            # salary_details
                lines.append(f"{title}:")
                lines += [f"  {show(row)}" for row in value]
            elif isinstance(value, dict):          # totals, headcounts, matrix
                lines.append(f"{title}:")
                for k, v in value.items():
                    lines.append(f"  {k}: {show(v) if isinstance(v, dict) else v}")
            else:
                lines.append(f"{title}: {value}")
        return "\n".join(lines)

    def export_pdf(self) -> bytes:
        if not self._report_data:
            raise ValueError("Generate the report before exporting it")

        def escape_pdf_text(text: str) -> str:
            ascii_only = text.encode("latin-1", errors="replace").decode("latin-1")
            return (
                ascii_only.replace("\\", "\\\\")
                .replace("(", "\\(")
                .replace(")", "\\)")
            )

        # A4 dimensions in PDF points (1 pt = 1/72 inch)
        page_width, page_height = 595.28, 841.89
        margin_left = 45.0
        margin_top = 55.0
        margin_bottom = 55.0
        line_height = 15.0
        font_size = 10

        wrapped_lines: list[str] = []
        for line in self._format_report_text().splitlines():
            wrapped_lines.extend(
                textwrap.wrap(line, width=90, subsequent_indent="    ") or [""]
            )

        # Split wrapped lines into pages
        pages_lines: list[list[str]] = []
        current_page: list[str] = []
        y = page_height - margin_top
        for line in wrapped_lines:
            if y < margin_bottom:
                pages_lines.append(current_page)
                current_page = []
                y = page_height - margin_top
            current_page.append(line)
            y -= line_height
        if current_page or not pages_lines:
            pages_lines.append(current_page)

        # Build PDF objects:
        # 1: Catalog, 2: Pages, 3: Helvetica Font, then pairs of (Page, ContentStream)
        objects: list[bytes] = []
        font_obj_num = 3
        page_obj_nums: list[int] = []
        content_obj_nums: list[int] = []

        next_obj_num = 4
        for _ in pages_lines:
            page_obj_nums.append(next_obj_num)
            content_obj_nums.append(next_obj_num + 1)
            next_obj_num += 2

        # Obj 1: Catalog
        objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

        # Obj 2: Pages
        kids_str = " ".join(f"{num} 0 R" for num in page_obj_nums)
        objects.append(
            f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_nums)} >>\nendobj\n".encode("latin-1")
        )

        # Obj 3: Standard Type1 Font (Helvetica)
        objects.append(
            b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
        )

        # Page + Stream objects
        for lines_on_page, page_num, stream_num in zip(pages_lines, page_obj_nums, content_obj_nums):
            stream_cmds = ["BT", f"/F1 {font_size} Tf"]
            cur_y = page_height - margin_top
            for line in lines_on_page:
                escaped = escape_pdf_text(line)
                stream_cmds.append(f"1 0 0 1 {margin_left:.2f} {cur_y:.2f} Tm ({escaped}) Tj")
                cur_y -= line_height
            stream_cmds.append("ET")
            raw_stream = ("\n".join(stream_cmds) + "\n").encode("latin-1")
            compressed = zlib.compress(raw_stream)

            page_obj = (
                f"{page_num} 0 obj\n"
                f"<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 {page_width:.2f} {page_height:.2f}] "
                f"/Resources << /Font << /F1 {font_obj_num} 0 R >> >> "
                f"/Contents {stream_num} 0 R >>\n"
                f"endobj\n"
            ).encode("latin-1")

            stream_obj = (
                f"{stream_num} 0 obj\n"
                f"<< /Length {len(compressed)} /Filter /FlateDecode >>\n"
                f"stream\n".encode("latin-1")
                + compressed
                + b"\nendstream\nendobj\n"
            )

            objects.append(page_obj)
            objects.append(stream_obj)

        # Assemble PDF with xref table
        out = BytesIO()
        out.write(b"%PDF-1.4\n")
        offsets = [0]
        for obj in objects:
            offsets.append(out.tell())
            out.write(obj)

        xref_pos = out.tell()
        out.write(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
        out.write(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.write(f"{off:010d} 00000 n \n".encode("latin-1"))

        out.write(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
        )
        return out.getvalue()

    def export_csv(self):
        if not self._report_data:
            raise ValueError("Generate the report before exporting it")
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["Report Type", type(self).__name__])
        writer.writerow(["Report ID", self._report_id])
        writer.writerow(["Period Start", self._period_start])
        writer.writerow(["Period End", self._period_end])

        def safe(x):   # stop spreadsheets running text as a formula
            if isinstance(x, str) and x.startswith(("=", "+", "-", "@")):
                return "'" + x
            return x

        for key, value in self._report_data.items():
            writer.writerow([])
            title = key.replace("_", " ").title()
            if isinstance(value, list):            # salary_details
                writer.writerow([title])
                if value:
                    writer.writerow(value[0].keys())
                    writer.writerows([safe(x) for x in row.values()] for row in value)
            elif isinstance(value, dict):
                writer.writerow([title])
                for k, v in value.items():
                    if isinstance(v, dict):        # role/shift matrix
                        writer.writerow([k, *(f"{a}: {b}" for a, b in v.items())])
                    else:
                        writer.writerow([k, v])
            else:
                writer.writerow([title, value])
        return output.getvalue()


class AccountingReport(Report):
    def __init__(
        self,
        report_id: str,
        period_start: date,
        period_end: date,
        generated_date: date,
        total_gross_pay: float,
        total_pay_by_role: list[float],
        total_pay_by_shift: list[float],
    ):
        super().__init__(report_id, period_start, period_end, generated_date)
        self._total_gross_pay = total_gross_pay
        self._total_pay_by_role = total_pay_by_role
        self._total_pay_by_shift = total_pay_by_shift
        # <<use>> Attendance, Employee

    def _calculate_period_salary(self, monthly_salary: float) -> float:
        total = 0.0
        month_cursor = self._period_start.replace(day=1)
        while month_cursor <= self._period_end:
            days_in_month = monthrange(month_cursor.year, month_cursor.month)[1]
            month_start = month_cursor
            month_end = month_cursor.replace(day=days_in_month)
            overlap_start = max(self._period_start, month_start)
            overlap_end = min(self._period_end, month_end)
            covered_days = (overlap_end - overlap_start).days + 1
            if covered_days > 0:
                total += float(monthly_salary) * covered_days / days_in_month
        
            # Advance to the first day of the next calendar month.
            if month_cursor.month == 12:
                month_cursor = month_cursor.replace(year=month_cursor.year + 1, month=1)
            else:
                month_cursor = month_cursor.replace(month=month_cursor.month + 1)
        
        return round(total, 2)

    def get_salary_details(self):
        employees = [e for e in self._get_employees()
                     if e._employee_status == EmployeeStatus.ACTIVE]
        self._salary_details = [
            {
                "employee_id": e._employee_id,
                "employee_name": f"{e._first_name} {e._last_name}",
                "role": type(e).__name__,
                "monthly_salary": round(float(e._salary), 2),
                "salary": self._calculate_period_salary(float(e._salary)),
                "shift": e._shift_type.value,
            }
            for e in employees
        ]
        return self._salary_details

    def calculate_total(self)-> float:
        details = (
            self._salary_details
            if getattr(self, "_salary_details", None) is not None
            else self.get_salary_details()
        )
        self._total_gross_pay = round(sum(row["salary"] for row in details), 2)
        return self._total_gross_pay

    def calculate_role_cost(self)-> dict[str, float]:
        details = (
            self._salary_details
            if getattr(self, "_salary_details", None) is not None
            else self.get_salary_details()
        )
        totals: dict[str, float] = {role: 0.0 for role in self.ROLE_NAMES}
        for row in details:
            role = row["role"]
            totals[role] = totals.get(role, 0.0) + row["salary"]

        self._total_pay_by_role = {role: round(amount, 2) for role, amount in totals.items()}
        return self._total_pay_by_role

    def calculate_shift_cost(self)-> dict[str, float]:
        details = (
            self._salary_details
            if getattr(self, "_salary_details", None) is not None
            else self.get_salary_details()
        )
        totals: dict[str, float] = {shift.value: 0.0 for shift in ShiftType}
        for row in details:
            shift = row["shift"]
            totals[shift] = totals.get(shift, 0.0) + row["salary"]

        self._total_pay_by_shift = {shift: round(amount, 2) for shift, amount in totals.items()}
        return self._total_pay_by_shift

    def generate(self)-> dict:
        self._salary_details = None
        details = self.get_salary_details()
        total = self.calculate_total()
        by_role = self.calculate_role_cost()
        by_shift = self.calculate_shift_cost()
        self._report_data = {
            "salary_details": details,
            "salary_basis": "Monthly salary, prorated by covered calendar days for partial months",
            "total_gross_pay": total,
            "payroll_by_role": by_role,
            "payroll_by_shift": by_shift,
        }
        return self._report_data

class StaffingReport(Report):
    def __init__(
        self,
        report_id: str,
        period_start: date,
        period_end: date,
        generated_date: date,
        total_headcount: int,
        headcount_role: int,
        headcount_shift: int,
        role_shift_matrix: list[str],
    ):
        super().__init__(report_id, period_start, period_end, generated_date)
        self._total_headcount = total_headcount
        self._headcount_role = headcount_role
        self._headcount_shift = headcount_shift
        self._role_shift_matrix = role_shift_matrix
        # <<use>> Employee, ShiftRoster

    def build_matrix(self)-> dict[str, dict[str, int]]:
        employees = [
            e for e in self._get_employees()
            if e._employee_status == EmployeeStatus.ACTIVE
        ]
        matrix: dict[str, dict[str, int]] = {
            role: {shift.value: 0 for shift in ShiftType}
            for role in self.ROLE_NAMES
        }
        for e in employees:
            role = type(e).__name__
            shift_val = e._shift_type.value
            if role in matrix and shift_val in matrix[role]:
                matrix[role][shift_val] += 1

        self._role_shift_matrix = matrix
        return self._role_shift_matrix

    def calculate_headcount(self) -> int:
        self._total_headcount = sum(
            1 for e in self._get_employees()
            if e._employee_status == EmployeeStatus.ACTIVE
        )
        return self._total_headcount

    def calculate_distribution_role(self) -> dict[str, int]:
        employees = [
            e for e in self._get_employees()
            if e._employee_status == EmployeeStatus.ACTIVE
        ]
        counts: dict[str, int] = {role: 0 for role in self.ROLE_NAMES}
        for e in employees:
            role = type(e).__name__
            if role in counts:
                counts[role] += 1

        self._headcount_role = counts
        return self._headcount_role

    def calculate_distribution_shift(self) -> dict[str, int]:
        employees = [
            e for e in self._get_employees()
            if e._employee_status == EmployeeStatus.ACTIVE
        ]
        counts: dict[str, int] = {shift.value: 0 for shift in ShiftType}
        for e in employees:
            shift_val = e._shift_type.value
            if shift_val in counts:
                counts[shift_val] += 1

        self._headcount_shift = counts
        return self._headcount_shift

    def generate(self) -> dict:
        total = self.calculate_headcount()
        by_role = self.calculate_distribution_role()
        by_shift = self.calculate_distribution_shift()
        matrix = self.build_matrix()
        self._report_data = {
            "total_active_headcount": total,
            "headcount_by_role": by_role,
            "headcount_by_shift": by_shift,
            "role_shift_matrix": matrix,
        }
        return self._report_data

class ReportSchedule:
    def __init__(self, schedule_id: str, report_type: ReportType, frequency: Frequency,
                 recipient_email: list[str], next_run_date: date, includes_accounting: bool):
        self._schedule_id = schedule_id
        self._report_type = report_type
        self._frequency = frequency
        self._recipient_email = recipient_email
        self._next_run_date = next_run_date
        self._includes_accounting = includes_accounting
        self._configured_by: Manager | None = None
        self._reports: list[Report] = []
        self._email_queue: list[dict] = []
        self._is_active = False

    def configure(self)-> "ReportSchedule":
        if not self._schedule_id or not isinstance(self._report_type, ReportType):
            raise ValueError("Schedule ID and valid report type are required")
        if not isinstance(self._frequency, Frequency):
            raise ValueError("Frequency must be WEEKLY or MONTHLY")
        if not isinstance(self._next_run_date, date) or isinstance(self._next_run_date, datetime):
            raise ValueError("A valid next run date is required")
        if (
            not isinstance(self._recipient_email, list)
            or not self._recipient_email
            or any(
                not isinstance(email, str) or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
                for email in self._recipient_email
            )
        ):
            raise ValueError("At least one valid recipient email is required")
        if self._configured_by is None:
            raise ValueError("A manager must configure the report schedule")
        if self._report_type == ReportType.ACCOUNTING and not self._includes_accounting:
            raise ValueError("Accounting schedule must include accounting reports")
        if self not in self._configured_by._report_schedules:
            self._configured_by._report_schedules.append(self)
        self._is_active = True
        return self

    def run_scheduled(self, run_date: date | None = None) -> Report | None:
        run_date = run_date or date.today()
        if not self._is_active:
            raise ValueError("Report schedule is not active")
        if self._configured_by is None:
            raise ValueError("A manager must configure the report schedule")
        if run_date < self._next_run_date:
            return None

        manager = self._configured_by
        team = list(manager._supervised_employees)
        if manager not in team and getattr(manager, "_employee_status", None) == EmployeeStatus.ACTIVE:
            team.append(manager)

        if self._report_type == ReportType.ACCOUNTING:
            report = AccountingReport(
                str(uuid.uuid4()), self._next_run_date, run_date, run_date, 0.0, {}, {}
            )
        else:
            report = StaffingReport(
                str(uuid.uuid4()), self._next_run_date, run_date, run_date, 0, {}, {}, {}
            )

        report._source_employees = team
        report._generated_by = manager
        report._schedule = self
        report.generate()
        report.save()
        self._reports.append(report)
        self.send_email(report)

        anchor_day = self._next_run_date.day
        next_date = self._next_run_date
        while next_date <= run_date:
            if self._frequency == Frequency.WEEKLY:
                next_date = next_date + timedelta(days=7)
            else:
                year = next_date.year + (1 if next_date.month == 12 else 0)
                month = 1 if next_date.month == 12 else next_date.month + 1
                day = min(anchor_day, calendar.monthrange(year, month)[1])
                next_date = date(year, month, day)
        self._next_run_date = next_date
        return report

    def send_email(self, report: Report | None = None) -> dict:
        if not self._recipient_email:
            raise ValueError("No report recipients configured")
        if report is None:
            report = self._reports[-1] if self._reports else None
        if report is None:
            raise ValueError("No generated report is available to send")
        message = {
            "recipients": list(self._recipient_email),
            "subject": f"EMS {type(report).__name__} - {report._period_start} to {report._period_end}",
            "report_id": report._report_id,
            "attachment_csv": report.export_csv(),
        }
        self._email_queue.append(message)
        return message


IP = "127.0.0.1"
MODULES = ["Employee", "Role", "Department", "Document", "Performance",
           "Reporting", "Security", "Audit"]
ROLE_FIELDS = {
    "Manager": ("management_level", "Management level"),
    "Mechanic": ("toolset", "Toolset"),
    "Attendant": ("work_station", "Work station"),
    "Cook": ("food_safety_certification_number", "Food safety certification no."),
}
CRITERIA_HINT = {
    "Cook": "e.g. Food safety compliance, Speed",
    "Mechanic": "e.g. Repair turnaround time, Quality",
    "Attendant": "e.g. Customer service, Punctuality",
    "Manager": "e.g. Leadership, Planning",
}


# ---------------------------------------------------------------- input helpers
def ask(prompt, default=None, required=True):
    while True:
        suffix = f" [{default}]" if default else ""
        raw = input(f"{prompt}{suffix}: ").strip()
        if not raw and default is not None:
            return default
        if raw or not required:
            return raw
        print("  This field is required.")


def parse_date(raw):
    raw = raw.strip().lower()
    if raw == "today":
        return date.today()
    if raw.startswith("+") and raw[1:].isdigit():
        return date.today() + timedelta(days=int(raw[1:]))
    return date.fromisoformat(raw)


def ask_date(prompt, default=None, required=True):
    while True:
        raw = ask(f"{prompt} (YYYY-MM-DD, today, +N)", default, required)
        if not raw:
            return None
        try:
            return parse_date(raw)
        except ValueError:
            print("  Invalid date.")


def ask_time(prompt):
    while True:
        raw = ask(f"{prompt} (HH:MM, blank = now)", required=False)
        if not raw:
            return datetime.now()
        try:
            h, m = raw.split(":")
            return datetime.combine(date.today(), time(int(h), int(m)))
        except ValueError:
            print("  Use HH:MM.")


def ask_float(prompt):
    while True:
        try:
            return float(ask(prompt))
        except ValueError:
            print("  Enter a number.")


def ask_int(prompt):
    while True:
        raw = ask(prompt)
        if raw.lstrip("-").isdigit():
            return int(raw)
        print("  Enter a whole number.")


def ask_yes(prompt):
    return ask(f"{prompt} (y/n)", "n").lower().startswith("y")


def ask_email(prompt, required=True):
    while True:
        raw = ask(prompt, required=required)
        if not raw or re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", raw):
            return raw
        print("  Invalid email.")


def ask_phone(prompt):
    while True:
        raw = ask(prompt)
        if re.fullmatch(r"\+?[0-9][0-9 \-]{6,18}", raw):
            return raw
        print("  Invalid phone number.")


def pick(title, items, label=str):
    if not items:
        print("  (nothing to choose from)")
        return None
    print(f"\n{title}")
    for i, item in enumerate(items, 1):
        print(f"  {i}. {label(item)}")
    while True:
        raw = input("Choose number (0 to cancel): ").strip()
        if raw in ("", "0"):
            return None
        if raw.isdigit() and 1 <= int(raw) <= len(items):
            return items[int(raw) - 1]
        print("  Invalid choice.")


def run_menu(title, options, back="Back"):
    while True:
        print(f"\n--- {title} ---")
        for i, (name, _) in enumerate(options, 1):
            print(f"  {i}. {name}")
        print(f"  0. {back}")
        raw = input("> ").strip()
        if raw == "0":
            return
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            try:
                options[int(raw) - 1][1]()
            except (ValueError, PermissionError) as err:
                print(f"  X {err}")
            except Exception as err:   # keep the app alive
                print(f"  X Unexpected error ({type(err).__name__}): {err}")
        else:
            print("  Invalid choice.")


def show(data, indent=2):
    pad = " " * indent
    for key, value in data.items():
        if isinstance(value, dict):
            print(f"{pad}{key}:")
            show(value, indent + 2)
        elif isinstance(value, list):
            print(f"{pad}{key}:" + ("" if value else " (none)"))
            for item in value:
                text = (", ".join(f"{a}: {b}" for a, b in item.items())
                        if isinstance(item, dict) else str(item))
                print(f"{pad}  - {text}")
        else:
            print(f"{pad}{key}: {value}")


def elabel(e):
    return (f"{e._employee_id}  {e._first_name} {e._last_name} "
            f"({type(e).__name__}, {e._employee_status.value})")


def audit(user, target, action, old="", new=""):
    entry = Audit(str(uuid.uuid4()), target, datetime.now(), IP, action, old, new)
    entry._performed_by = user
    entry.log_change()


def require(user, module, write=True):
    role = user._access_role
    if not user._is_logged_in or role is None:
        raise PermissionError("Not authorised")
    if not any(p._module == module and (p._can_write if write else p._can_read)
               for p in role._permissions):
        raise PermissionError(f"{'Write' if write else 'Read'} access denied")


def make_role(role_id, name, can_read_salary, can_write_salary, perms):
    role = AccessRole(role_id, name, can_read_salary, can_write_salary)
    for i, (module, can_read, can_write) in enumerate(perms, 1):
        role.manage_permission("add", Permission(f"{role_id}-P{i}", module, can_read, can_write))
    return role


# ------------------------------------------------------------------------- app
class EMSApp:
    def __init__(self):
        self.users: list[User] = []
        self.admins: list[SuperAdministrator] = []
        self.employees: list[Employee] = []      # shared by HR and Super Admins
        self.departments: list[Department] = []  # shared by HR and Super Admins
        self.roles: list[AccessRole] = []        # shared by Super Admins
        self.demo_accounts: list[tuple] = []
        self._seq = itertools.count(1)
        self._uid = itertools.count(10)
        self.shifts = {
            ShiftType.MORNING: Shift("S-AM", ShiftType.MORNING, time(8, 0), time(16, 0)),
            ShiftType.AFTERNOON: Shift("S-PM", ShiftType.AFTERNOON, time(13, 0), time(21, 0)),
        }
        self._seed()

    # ---------------------------------------------------------------- basics
    def nid(self, prefix):
        return f"{prefix}-{next(self._seq):05d}"

    def employee_of(self, user):
        return next((e for e in self.employees if e._user is user), None)

    def cycles(self):
        return [c for u in self.users if isinstance(u, AuthorisedHRPersonnel)
                for c in u._review_cycles]

    def team(self, mgr):
        return [e for e in mgr._supervised_employees
                if e._employee_status != EmployeeStatus.TERMINATED]

    def active_staff(self):
        return [e for e in self.employees if e._employee_status != EmployeeStatus.TERMINATED]

    def provision_account(self, emp, email, password, actor=None):
        if any(u._email.lower() == email.lower() for u in self.users):
            raise ValueError("That login email is already in use")
        user = User(f"U-{next(self._uid):03d}", email, password)
        role = self.manager_role if isinstance(emp, Manager) else self.standard_role
        user._access_role = role
        role._users.append(user)
        emp._user = user
        self.users.append(user)
        if not emp._leave_balances:
            bal = LeaveBalance(self.nid("LB"), 14, 0, date.today().year)
            bal._employee = emp
            emp._leave_balances.append(bal)
        if actor is not None:
            audit(actor, emp._employee_id, "PROVISION_ACCOUNT", "", email)
        return user

    def sync_default_role(self, emp):
        user = emp._user
        if user is None or user._access_role not in (self.manager_role, self.standard_role):
            return
        new = self.manager_role if isinstance(emp, Manager) else self.standard_role
        if new is not user._access_role:
            if user in user._access_role._users:
                user._access_role._users.remove(user)
            user._access_role = new
            new._users.append(user)

    # ------------------------------------------------------------------ seed
    def _seed(self):
        today = date.today()
        admin_role = make_role("ROLE-ADM", "Super Administrator", True, True, [
            ("Security", True, True), ("Audit", True, False), ("Employee", True, True),
            ("Role", True, True), ("Department", True, True), ("Document", True, True),
            ("Performance", True, True), ("Reporting", True, False)])
        for sid in ("111041", "113482", "110959"):
            a = SuperAdministrator(sid, f"{sid}@siswa.unimas.my", f"Admin#{sid}")
            a._access_role = admin_role
            admin_role._users.append(a)
            a._assigned_roles = self.roles
            a._managed_employees = self.employees
            a._managed_departments = self.departments
            self.admins.append(a)
            self.users.append(a)
            self.demo_accounts.append(("Super Administrator", a._email, f"Admin#{sid}"))

        boss = self.admins[0]
        boss._is_logged_in = True          # seeding only
        hr_role = make_role("ROLE-HR", "HR", True, True, [
            ("Employee", True, True), ("Role", True, True), ("Department", True, True),
            ("Document", True, True), ("Performance", True, True), ("Reporting", True, False)])
        self.manager_role = make_role("ROLE-MGR", "Manager", True, True,
                                      [("Employee", True, False), ("Reporting", True, False)])
        self.standard_role = make_role("ROLE-STD", "Standard User", False, False,
                                       [("Employee", False, False)])
        for role in (hr_role, self.manager_role, self.standard_role):
            boss.manage_access_role("create", role, IP)
        boss.restrict_manager_salary_access(self.manager_role, False, False, IP)

        hr = AuthorisedHRPersonnel("U-HR1", "hr@ems.my", "Hr#12345")
        hr._managed_employees = self.employees
        hr._managed_departments = self.departments
        boss.manage_access_role("assign", hr_role, IP, user=hr)
        self.users.append(hr)
        self.demo_accounts.append(("HR", hr._email, "Hr#12345"))
        boss._is_logged_in = False

        kitchen, ops = Department("D-01", "Kitchen"), Department("D-02", "Operations")
        hr.add_managed_department(kitchen)
        hr.add_managed_department(ops)

        staff = [
            ("Manager", {"first_name": "Aisyah", "last_name": "Rahman", "salary": 5200.0,
                         "shift_type": ShiftType.MORNING, "management_level": "Senior"},
             kitchen, "aisyah@ems.my", "Mgr#12345"),
            ("Cook", {"first_name": "Ben", "last_name": "Lim", "salary": 2600.0,
                      "shift_type": ShiftType.MORNING,
                      "food_safety_certification_number": "FS-2026-001"},
             kitchen, "ben@ems.my", "Cook#1234"),
            ("Attendant", {"first_name": "Chong", "last_name": "Wei", "salary": 2200.0,
                           "shift_type": ShiftType.AFTERNOON, "work_station": "Counter 1"},
             ops, "chong@ems.my", "Att#12345"),
            ("Mechanic", {"first_name": "Dinesh", "last_name": "Raj", "salary": 3000.0,
                          "shift_type": ShiftType.MORNING, "toolset": "Diagnostic kit"},
             ops, "dinesh@ems.my", "Mech#1234"),
        ]
        hr._is_logged_in = True            # seeding only
        manager = None
        for role_type, details, dept, email, pw in staff:
            contact = ContactInformation("012-3456789", "013-9876543", email, "Emergency Contact")
            address = Address("Jalan Merdeka 1", "Sibu", "Sarawak", "96000", "Malaysia")
            emp = hr.create_employee_profile(role_type, details, contact, address, dept, IP)
            self.provision_account(emp, email, pw)
            self.demo_accounts.append((role_type, email, pw))
            if manager is None:
                manager = emp
            else:
                hr.designate_supervisor(emp, manager, IP)
            ShiftRoster.create_recurring(
                emp, self.shifts[emp._shift_type], manager, today,
                today + timedelta(days=13), f"R-{emp._employee_id}")
        hr.configure_review_cycle(CycleType.ANNUAL, date(today.year, 1, 1),
                                  date(today.year, 12, 31), IP)
        hr._is_logged_in = False

    # --------------------------------------------------------- login / reset
    def verify_code(self, user):
        for _ in range(3):
            code = ask("Enter the 6-digit code from the email")
            try:
                user.verify_mfa(code)
                return
            except ValueError as err:
                print(f"  X {err}")
                if "no longer valid" in str(err):
                    raise
        raise ValueError("Too many incorrect codes. Please log in again.")

    def step_up(self, user):
        print("Extra verification (MFA) is required for this action.")
        user.login(getpass.getpass("Password: "))
        print("  (the line above simulates the email)")
        self.verify_code(user)

    def login_flow(self):
        email = ask("Email")
        password = getpass.getpass("Password: ")
        user = next((u for u in self.users if u._email.lower() == email.lower()), None)
        if user is None:
            raise ValueError("Invalid email or password")
        user.login(password)
        print("  (the line above simulates the email)")
        self.verify_code(user)
        return user

    def forgot_password(self):
        email = ask("Account email")
        user = next((u for u in self.users if u._email.lower() == email.lower()), None)
        if user is not None:
            user.forgot_password()
            print("  (the line above simulates the email)")
            token = ask("Paste the reset code")
            new_pw = getpass.getpass("New password (min 8 characters): ")
            user.reset_password(token, new_pw)
            audit(user, user._user_id, "PASSWORD_RESET", "", "")
            print("Password updated. You can log in now.")
        else:
            print("If that email exists, a reset code has been sent.")

    def print_accounts(self):
        print("\nDemo accounts (email / password):")
        for role, email, pw in self.demo_accounts:
            print(f"  {role:<20} {email:<28} {pw}")

    def run(self):
        print("=" * 56)
        print("  Employee Management System (EMS)")
        print("=" * 56)
        self.print_accounts()
        while True:
            print("\n1. Log in\n2. Forgot password\n3. Show demo accounts\n0. Exit")
            choice = input("> ").strip()
            try:
                if choice == "1":
                    self.session(self.login_flow())
                elif choice == "2":
                    self.forgot_password()
                elif choice == "3":
                    self.print_accounts()
                elif choice == "0":
                    print("Goodbye.")
                    return
            except (ValueError, PermissionError) as err:
                print(f"  X {err}")
            except (KeyboardInterrupt, EOFError):
                print("\nGoodbye.")
                return

    def session(self, user):
        emp = self.employee_of(user)
        if emp is not None and emp._employee_status == EmployeeStatus.TERMINATED:
            user._is_logged_in = False
            raise ValueError("This account has been deactivated")
        print(f"\nWelcome, {user._email}  [{user._access_role._role_name if user._access_role else 'no role'}]")
        try:
            if isinstance(user, SuperAdministrator):
                self.admin_menu(user)
            elif isinstance(user, AuthorisedHRPersonnel):
                self.hr_menu(user)
            elif isinstance(emp, Manager):
                self.manager_menu(user, emp)
            elif emp is not None:
                self.employee_menu(user, emp)
            else:
                print("No employee profile is linked to this account.")
        finally:
            user._is_logged_in = False
            print("Logged out.")

    # ============================================================ SUPER ADMIN
    def admin_menu(self, admin):
        run_menu("Super Administrator", [
            ("Manage security and access", lambda: self.security_menu(admin)),
            ("HR functions (employees, roles, performance, reports)", lambda: self.hr_menu(admin)),
            ("View audit log", lambda: self.view_audit(admin)),
        ], back="Log out")

    def security_menu(self, admin):
        run_menu("Security and access", [
            ("List access roles", self.list_roles),
            ("Create access role", lambda: self.create_role(admin)),
            ("Assign role to a user", lambda: self.assign_role(admin)),
            ("Add / update / remove a role permission", lambda: self.modify_permission(admin)),
            ("Restrict Manager salary access", lambda: self.restrict_salary(admin)),
            ("Send password reset to a user", lambda: self.reset_password(admin)),
            ("List user accounts", self.list_users),
        ])

    def list_roles(self):
        for r in self.roles:
            perms = ", ".join(f"{p._module}({'R' if p._can_read else '-'}{'W' if p._can_write else '-'})"
                              for p in r._permissions)
            print(f"  {r._role_name:<22} salary R/W={r._can_read_salary}/{r._can_write_salary}"
                  f" users={len(r._users)}\n      {perms}")

    def list_users(self):
        for u in self.users:
            role = u._access_role._role_name if u._access_role else "-"
            print(f"  {u._user_id:<8} {u._email:<30} {role}")

    def _perm_inputs(self, module=None):
        module = module or pick("Module", MODULES)
        if module is None:
            raise ValueError("Cancelled")
        return module, ask_yes("  Can read?"), ask_yes("  Can write?")

    def create_role(self, admin):
        name = ask("Role name")
        role = AccessRole(self.nid("ROLE"), name, ask_yes("Can read salary?"),
                          ask_yes("Can write salary?"))
        print("Add at least one permission.")
        while True:
            module, r, w = self._perm_inputs()
            role.manage_permission("add", Permission(self.nid("PERM"), module, r, w))
            if not ask_yes("Add another permission?"):
                break
        admin.manage_access_role("create", role, IP)
        print(f"Role '{name}' created.")

    def assign_role(self, admin):
        user = pick("User", [u for u in self.users if u is not admin],
                    lambda u: f"{u._email} (now: {u._access_role._role_name if u._access_role else '-'})")
        role = user and pick("New role", self.roles, lambda r: r._role_name)
        if not role:
            return
        admin.manage_access_role("assign", role, IP, user=user)
        print(f"{user._email} is now '{role._role_name}'.")

    def modify_permission(self, admin):
        role = pick("Role", self.roles, lambda r: r._role_name)
        action = role and pick("Action", ["add", "update", "remove"])
        if not action:
            return
        if action == "add":
            module, r, w = self._perm_inputs()
            perm = Permission(self.nid("PERM"), module, r, w)
        else:
            old = pick("Permission", role._permissions,
                       lambda p: f"{p._module} R={p._can_read} W={p._can_write}")
            if old is None:
                return
            if action == "update":
                _, r, w = self._perm_inputs(old._module)
                perm = Permission(old._permission_id, old._module, r, w)
            else:
                perm = old
        admin.modify_permission(role, action, perm, IP)
        print("Permission changed.")

    def restrict_salary(self, admin):
        role = pick("Manager role", [r for r in self.roles if r._role_name == "Manager"],
                    lambda r: f"{r._role_name} (read={r._can_read_salary}, write={r._can_write_salary})")
        if role is None:
            return
        r, w = ask_yes("Allow reading salary?"), ask_yes("Allow editing salary?")
        self.step_up(admin)
        admin.restrict_manager_salary_access(role, r, w, IP)
        print("Manager salary access updated.")

    def reset_password(self, admin):
        user = pick("User", self.users, lambda u: u._email)
        if user is None:
            return
        admin.reset_user_password(user, IP)
        print("  (the line above simulates the email to the user, who can use 'Forgot password')")

    def view_audit(self, admin):
        uid = ask("Filter by user ID (blank = all)", required=False) or None
        rid = ask("Filter by record ID (blank = all)", required=False) or None
        start = ask_date("From", required=False)
        end = ask_date("To", required=False)
        rows = admin.view_audit_log(uid, rid, start, end)
        print(f"{len(rows)} entries (newest first, showing up to 40)")
        for e in rows[:40]:
            print(f"  {e['timestamp']:%Y-%m-%d %H:%M} {str(e['performed_by.user_id']):<7} "
                  f"{e['action_type']:<24} {e['target_record_id'][:14]:<14} "
                  f"{e['previous_value']!r} -> {e['new_value']!r}")

    # ==================================================================== HR
    def hr_menu(self, hr):
        run_menu("HR", [
            ("Employee profiles", lambda: self.core_menu(hr)),
            ("Roles and hierarchy", lambda: self.hierarchy_menu(hr)),
            ("Review cycles", lambda: self.cycle_menu(hr)),
            ("Reports", lambda: self.report_menu(hr)),
        ], back="Back / Log out")

    def core_menu(self, hr):
        run_menu("Employee profiles", [
            ("List employees", lambda: [print("  " + elabel(e)) for e in self.employees]),
            ("View a profile", lambda: self.view_profile(hr)),
            ("Create a profile", lambda: self.create_employee(hr)),
            ("Update name / salary / shift", lambda: self.update_employee(hr)),
            ("Update contact details / address", lambda: self.update_contact(hr)),
            ("Change employment status", lambda: self.change_status(hr)),
            ("Manage documents", lambda: self.manage_docs(hr)),
            ("Send document expiry alerts", self.send_doc_alerts),
        ])

    def view_profile(self, viewer, emp=None):
        emp = emp or pick("Employee", self.employees, elabel)
        if emp:
            show(emp.view_profile(viewer))

    def create_employee(self, hr):
        role_type = pick("Role", list(ROLE_FIELDS))
        if role_type is None:
            return
        field, field_label = ROLE_FIELDS[role_type]
        first, last = ask("First name"), ask("Last name")
        salary = ask_float("Monthly salary")
        shift = pick("Default shift", [ShiftType.MORNING, ShiftType.AFTERNOON],
                     lambda s: s.value.title())
        extra = shift and ask(field_label)
        dept = extra and pick("Department", self.departments, lambda d: d._department_name)
        if not dept:
            print("Cancelled.")
            return
        email = ask_email("Login email")
        if any(u._email.lower() == email.lower() for u in self.users):
            raise ValueError("That login email is already in use")
        contact = ContactInformation(ask_phone("Mobile number"), ask_phone("Emergency contact number"),
                                     ask_email("Personal email"), ask("Emergency contact name"))
        address = Address(ask("Street"), ask("City"), ask("State"), ask("Postal code"),
                          ask("Country", "Malaysia"))
        details = {"first_name": first, "last_name": last, "salary": salary,
                   "shift_type": shift, field: extra}
        emp = hr.create_employee_profile(role_type, details, contact, address, dept, IP)
        temp_pw = secrets.token_urlsafe(6) + "#1"
        self.provision_account(emp, email, temp_pw, hr)
        print(f"Created {emp._employee_id} ({role_type}, Active).")
        print(f"Login: {email}  temporary password: {temp_pw}")

    def update_employee(self, hr):
        emp = pick("Employee", self.active_staff(), elabel)
        if emp is None:
            return
        print("Leave blank to keep the current value.")
        changes = {}
        for field, label in (("first_name", "First name"), ("last_name", "Last name")):
            v = ask(f"{label} [{getattr(emp, '_' + field)}]", required=False)
            if v:
                changes[field] = v
        v = ask(f"Salary [{emp._salary}]", required=False)
        if v:
            changes["salary"] = float(v)
        s = pick("New shift (cancel = keep)", [ShiftType.MORNING, ShiftType.AFTERNOON],
                 lambda x: x.value.title())
        if s:
            changes["shift_type"] = s
        if "salary" in changes:
            self.step_up(hr)
        hr.update_employee_profile(emp, changes, IP)
        print("Profile updated.")

    def update_contact(self, hr):
        require(hr, "Employee", True)
        emp = pick("Employee", self.active_staff(), elabel)
        if emp is None:
            return
        if emp._contact_information is None:
            raise ValueError("No contact information on record")
        print("Leave blank to keep the current value.")
        changes = {}
        for f in ("mobile_number", "emergency_contact_number", "personal_email",
                  "emergency_contact_name", "street", "city", "state", "postal_code", "country"):
            v = ask(f.replace("_", " ").title(), required=False)
            if v:
                changes[f] = v
        for field, old, new in emp._contact_information.update_information(changes):
            audit(hr, emp._employee_id, f"UPDATE_CONTACT:{field}", str(old), str(new))
        print("Contact details updated.")

    def change_status(self, hr):
        emp = pick("Employee", self.active_staff(), elabel)
        status = emp and pick("New status", list(EmployeeStatus), lambda s: s.value)
        if not status:
            return
        hr.manage_employee_status(emp, status, IP)
        print(f"{emp._employee_id} is now {status.value}.")

    def manage_docs(self, hr):
        emp = pick("Employee", self.active_staff(), elabel)
        action = emp and pick("Action", ["upload", "set_expiry", "remove"])
        if not action:
            return
        if action == "upload":
            doc = Document(self.nid("DOC"), ask("Document type (e.g. Certificate)"),
                           ask("File name (.pdf/.jpg/.png)"), None, None)
            expiry = ask_date("Expiry date", required=False)
            hr.manage_documentation("upload", emp, doc, IP, expiry)
        else:
            doc = pick("Document", emp._documents,
                       lambda d: f"{d._file_name} (expires {d._expiry_date})")
            if doc is None:
                return
            expiry = ask_date("New expiry date") if action == "set_expiry" else None
            hr.manage_documentation(action, emp, doc, IP, expiry)
        print("Done. Expiry alerts are set 30 days before expiry.")

    def send_doc_alerts(self):
        sent = 0
        for e in self.employees:
            for d in e._documents:
                if d._alert is not None and d._alert.send_alert(d._file_name, d._expiry_date):
                    sent += 1
                    print(f"   (for {e._first_name} {e._last_name})")
        print(f"{sent} alert(s) sent.")

    def hierarchy_menu(self, hr):
        run_menu("Roles and hierarchy", [
            ("Change an employee's role", lambda: self.change_role(hr)),
            ("Move employee to another department", lambda: self.move_department(hr)),
            ("Designate a supervisor", lambda: self.set_supervisor(hr)),
            ("Add a department", lambda: self.add_department(hr)),
            ("View hierarchy", self.view_hierarchy),
        ])

    def change_role(self, hr):
        emp = pick("Employee", self.active_staff(), elabel)
        role_type = emp and pick("New role", list(ROLE_FIELDS))
        if not role_type:
            return
        field, label = ROLE_FIELDS[role_type]
        new = hr.manage_role(emp, role_type, {field: ask(label)}, IP)
        self.sync_default_role(new)
        print(f"{new._employee_id} is now a {type(new).__name__}.")

    def move_department(self, hr):
        emp = pick("Employee", self.active_staff(), elabel)
        dept = emp and pick("New department", self.departments, lambda d: d._department_name)
        if dept:
            hr.manage_hierarchy(emp, dept, IP)
            print("Moved.")

    def set_supervisor(self, hr):
        emp = pick("Employee", self.active_staff(), elabel)
        mgrs = [e for e in self.active_staff() if isinstance(e, Manager) and e is not emp]
        boss = emp and pick("Supervisor (Manager)", mgrs, elabel)
        if boss:
            hr.designate_supervisor(emp, boss, IP)
            print("Supervisor set.")

    def add_department(self, hr):
        require(hr, "Department", True)
        name = ask("Department name")
        if any(d._department_name.lower() == name.lower() for d in self.departments):
            raise ValueError("Department already exists")
        hr.add_managed_department(Department(self.nid("D"), name))
        audit(hr, name, "CREATE_DEPARTMENT", "", name)
        print("Department added.")

    def view_hierarchy(self):
        for d in self.departments:
            print(f"\n{d._department_name}")
            for e in d._employees:
                boss = e._supervisor
                print(f"  {elabel(e)}  -> reports to "
                      f"{boss._first_name + ' ' + boss._last_name if boss else '-'}")

    def cycle_menu(self, hr):
        run_menu("Review cycles", [
            ("Configure a review cycle", lambda: self.configure_cycle(hr)),
            ("List review cycles", lambda: [print(f"  {c._cycle_id} {c._cycle_type.value} "
                                                   f"{c._start_date} to {c._end_date}, "
                                                   f"{len(c._reviews)} review(s)")
                                            for c in self.cycles()]),
        ])

    def configure_cycle(self, hr):
        ctype = pick("Cycle type", list(CycleType), lambda c: c.value.replace("_", "-").title())
        if ctype is None:
            return
        hr.configure_review_cycle(ctype, ask_date("Start date"), ask_date("End date"), IP)
        print("Review cycle configured.")

    def report_menu(self, hr):
        run_menu("Reports", [
            ("Generate Employee Accounting Report (needs MFA)", lambda: self.make_report(hr, ReportType.ACCOUNTING)),
            ("Generate Staffing Report", lambda: self.make_report(hr, ReportType.STAFFING)),
            ("Export a generated report (PDF / CSV)", lambda: self.export(hr)),
        ])

    def make_report(self, hr, rtype):
        if rtype == ReportType.ACCOUNTING:
            self.step_up(hr)
        start, end = ask_date("Period start"), ask_date("Period end")
        report = hr.generate_report(rtype, start, end, IP)
        print("\n" + report._format_report_text())

    def export(self, hr):
        report = pick("Report", hr._reports,
                      lambda r: f"{type(r).__name__} {r._period_start} to {r._period_end} ({r._report_id[:8]})")
        fmt = report and pick("Format", ["PDF", "CSV"])
        if not fmt:
            return
        data = hr.export_report(report, fmt, IP)
        folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exports")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, f"{type(report).__name__}_{report._report_id[:8]}.{fmt.lower()}")
        if fmt == "PDF":
            with open(path, "wb") as f:
                f.write(data)
        else:
            with open(path, "w", newline="", encoding="utf-8") as f:
                f.write(data)
        print(f"Saved to {path}")

    # ================================================================ MANAGER
    def manager_menu(self, user, mgr):
        run_menu(f"Manager - {mgr._first_name}", [
            ("My team: view profiles", lambda: self.team_profiles(user, mgr)),
            ("Manage shifts and schedule", lambda: self.shift_menu(user, mgr)),
            ("Review leave requests", lambda: self.review_leave(user, mgr)),
            ("Track performance and discipline", lambda: self.perf_menu(user, mgr)),
            ("Review attendance (flag missed clock-in/out)", lambda: self.review_attendance(user, mgr)),
            ("Scheduled reports", lambda: self.schedule_menu(user, mgr)),
            ("My own attendance and leave", lambda: self.employee_menu(user, mgr)),
        ], back="Log out")

    def team_profiles(self, user, mgr):
        self.view_profile(user, pick("Team member", self.team(mgr), elabel))

    # ----- shifts
    def shift_menu(self, user, mgr):
        run_menu("Shifts and schedule", [
            ("View daily roster", lambda: self.daily_roster(mgr)),
            ("Assign / change a shift", lambda: self.assign_shift(user, mgr)),
            ("Swap two shifts (same date)", lambda: self.swap_shift(user, mgr)),
            ("Mark an employee unavailable", lambda: self.mark_unavailable(user, mgr)),
            ("Create recurring shifts", lambda: self.recurring(user, mgr)),
            ("View coverage alerts", lambda: self.show_alerts(mgr)),
        ])

    def scope(self, mgr):
        return [mgr] + self.team(mgr)

    def daily_roster(self, mgr):
        d = ask_date("Date", "today")
        rows = ShiftRoster("VIEW", d, False, False).view_shift_roster(d, self.scope(mgr))
        if not rows:
            print("  No roster entries for that date.")
        for r in rows:
            label = r["shift_type"] or "UNAVAILABLE"
            times = f"{r['start_time']:%H:%M}-{r['end_time']:%H:%M}" if r["start_time"] else ""
            print(f"  {label:<12} {r['employee_name']:<18} {r['role']:<10} {times}"
                  f"{'  (override)' if r['is_override'] else ''}")

    def assign_shift(self, user, mgr):
        emp = pick("Employee", self.scope(mgr), elabel)
        d = emp and ask_date("Date")
        stype = d and pick("Shift", [ShiftType.MORNING, ShiftType.AFTERNOON], lambda s: s.value.title())
        if not stype:
            return
        shift = self.shifts[stype]
        roster = next((r for r in emp._shift_rosters if r._date == d), None) \
            or ShiftRoster(self.nid("R"), d, False, False)
        old = roster._shift._shift_id if roster._shift else ""
        try:
            roster.manage_shift(emp, shift, mgr, "assign")
        except ValueError as err:
            if "override" in str(err) and ask_yes(f"{err}. Override?"):
                roster.manage_shift(emp, shift, mgr, "override")
            else:
                raise
        audit(user, roster._roster_id, "ASSIGN_SHIFT", old, shift._shift_id)
        print("Roster updated.")
        for alert in roster.check_coverage(required_roles=("Cook",), managers=[mgr]):
            print(f"  ! Coverage warning: {alert._message}")

    def rosters_on(self, mgr, d):
        return [r for e in self.scope(mgr) for r in e._shift_rosters
                if r._date == d and r._shift is not None and not r._is_unavailable]

    def swap_shift(self, user, mgr):
        d = ask_date("Date")
        label = lambda r: f"{r._employee._first_name} {r._employee._last_name} - {r._shift._shift_type.value.title()}"
        first = pick("First entry", self.rosters_on(mgr, d), label)
        second = first and pick("Swap with", [r for r in self.rosters_on(mgr, d) if r is not first], label)
        if not second:
            return
        first.manage_shift(action="swap", other_roster=second)
        audit(user, first._roster_id, "SWAP_SHIFT", second._roster_id, first._roster_id)
        print("Shifts swapped (both marked as override).")

    def mark_unavailable(self, user, mgr):
        emp = pick("Employee", self.scope(mgr), elabel)
        d = emp and ask_date("Date")
        if not d:
            return
        roster = next((r for r in emp._shift_rosters if r._date == d), None) \
            or ShiftRoster(self.nid("R"), d, False, False)
        roster.manage_shift(emp, None, mgr, "unavailable")
        audit(user, roster._roster_id, "MARK_UNAVAILABLE", "", str(d))
        print("Marked unavailable.")

    def recurring(self, user, mgr):
        emp = pick("Employee", self.scope(mgr), elabel)
        stype = emp and pick("Shift", [ShiftType.MORNING, ShiftType.AFTERNOON], lambda s: s.value.title())
        if not stype:
            return
        start, end = ask_date("Start date"), ask_date("End date")
        days = tuple(range(5)) if ask_yes("Weekdays only (Mon-Fri)?") else tuple(range(7))
        made = ShiftRoster.create_recurring(emp, self.shifts[stype], mgr, start, end,
                                            self.nid("RC"), days)
        audit(user, emp._employee_id, "RECURRING_SHIFTS", "", f"{len(made)} from {start} to {end}")
        print(f"{len(made)} roster entries created.")

    def show_alerts(self, mgr):
        if not mgr._coverage_alerts:
            print("  No coverage alerts.")
        for a in mgr._coverage_alerts:
            print(f"  {a._date} {a._shift_type.value}: {a._message}")

    # ----- leave
    def mark_leave_rosters(self, mgr, req):
        emp = req._employee
        rosters, d = [], req._start_date
        while d <= req._end_date:
            roster = next((r for r in emp._shift_rosters if r._date == d), None) \
                or ShiftRoster(self.nid("R"), d, False, False)
            roster.manage_shift(emp, None, mgr, "unavailable")
            rosters.append(roster)
            d += timedelta(days=1)
        req._shift_rosters = rosters

    def approve_leave(self, user, mgr, req):
        if isinstance(req, AnnualLeave) and not req._leave_balance.check_balance(req.get_day_count()):
            raise ValueError("Employee has insufficient annual leave balance")
        self.mark_leave_rosters(mgr, req)
        mgr.manage_leave(req, "approve", manager=mgr)
        audit(user, req._request_id, "LEAVE_APPROVED", "PENDING", "APPROVED")
        print(f"Employee notified. Roster marked unavailable for {req.get_day_count()} day(s).")

    def review_leave(self, user, mgr):
        pending = [r for e in self.team(mgr) for r in e._leave_requests
                   if r._status == LeaveStatus.PENDING]
        req = pick("Pending requests", pending, lambda r: (
            f"{r._request_id} {r._employee._first_name} {r._employee._last_name} "
            f"{r._leave_type.value.title()} {r._start_date} to {r._end_date} ({r.get_day_count()}d)"))
        action = req and pick("Decision", ["approve", "reject", "modify dates"])
        if not action:
            return
        if action == "approve":
            self.approve_leave(user, mgr, req)
        elif action == "reject":
            mgr.manage_leave(req, "reject", manager=mgr)
            audit(user, req._request_id, "LEAVE_REJECTED", "PENDING", "REJECTED")
            print("Request rejected. Employee notified.")
        else:
            mgr.manage_leave(req, "modify", start_date=ask_date("New start date"),
                             end_date=ask_date("New end date"))
            audit(user, req._request_id, "LEAVE_MODIFIED", "", f"{req._start_date} to {req._end_date}")
            print("Dates modified. Employee notified.")
            if ask_yes("Approve the modified request now?"):
                self.approve_leave(user, mgr, req)

    # ----- performance and discipline
    def perf_menu(self, user, mgr):
        run_menu("Performance and discipline", [
            ("Log a performance review", lambda: self.log_review(user, mgr)),
            ("Log a disciplinary incident / warning", lambda: self.log_incident(user, mgr)),
            ("View an employee's history", lambda: self.history(mgr)),
        ])

    def log_review(self, user, mgr):
        if not self.cycles():
            raise ValueError("HR has not configured a review cycle yet")
        emp = pick("Employee", self.team(mgr), elabel)
        cycle = emp and pick("Review cycle", self.cycles(),
                             lambda c: f"{c._cycle_type.value} {c._start_date} to {c._end_date}")
        if not cycle:
            return
        print(f"Criteria {CRITERIA_HINT[type(emp).__name__]} (blank criteria = finish)")
        scores = {}
        while True:
            crit = ask("Criteria", required=False)
            if not crit:
                break
            score = ask_int("Score (0-100)")
            if not 0 <= score <= 100:
                print("  Score must be 0 to 100.")
                continue
            scores[crit] = score
        if not scores:
            raise ValueError("Add at least one score")
        review = PerformanceReview(self.nid("PR"), date.today(), 0.0, "")
        review._employee, review._manager, review._review_cycle = emp, mgr, cycle
        mgr.log_performance(review, scores, ask("Comment", required=False))
        review.log_performance()
        cycle._reviews.append(review)
        audit(user, review._review_id, "LOG_PERFORMANCE", "", f"{emp._employee_id}: {review._overall_score}")
        print(f"Saved. Overall score: {review._overall_score}")

    def log_incident(self, user, mgr):
        emp = pick("Employee", self.team(mgr), elabel)
        if emp is None:
            return
        incident = DisciplinaryIncident(self.nid("INC"), ask("Incident type (e.g. Tardiness)"),
                                        date.today(), ask("Description"))
        incident._employee, incident._logged_by = emp, mgr
        mgr.log_disciplinary_incident(incident)
        wtype = pick("Issue a warning?", list(WarningType), lambda w: w.value.title())
        if wtype:
            warning = Warning(self.nid("WRN"), wtype, date.today(), "")
            warning.issue_warning()
            ack = ask("Signed acknowledgement file (blank = later)", required=False)
            if ack:
                warning.upload_acknowledgement(ack)
            incident._warnings.append(warning)
        audit(user, incident._incident_id, "LOG_INCIDENT", "", f"{emp._employee_id}: {incident._incident_type}")
        print("Incident saved.")

    def history(self, mgr):
        emp = pick("Employee", self.team(mgr), elabel)
        if emp is None:
            return
        print("Reviews:")
        for r in emp._performance_reviews:
            print(f"  {r._review_date}  overall {r._overall_score}  {r._comment}")
        print("Incidents:")
        for i in emp._disciplinary_incidents:
            w = ", ".join(x._warning_type.value for x in i._warnings) or "no warning"
            print(f"  {i._date}  {i._incident_type}: {i._description} ({w})")

    # ----- attendance review (use case E1) and scheduled reports
    def review_attendance(self, user, mgr):
        d = ask_date("Date to review", "today")
        now = datetime.now()
        for e in self.team(mgr):
            roster = next((r for r in e._shift_rosters
                           if r._date == d and r._shift and not r._is_unavailable), None)
            if roster is None:
                continue
            att = next((a for a in e._attendance_records if a._date == d), None)
            if att is None:
                att = Attendance(self.nid("ATT"), d, None, None, None, 0.0)
                att._employee, att._shift_roster = e, roster
                e._attendance_records.append(att)
            name = f"{e._first_name} {e._last_name}"
            if att._clock_in and att._clock_out:
                print(f"  OK       {name}: {att._working_status.value}, OT {att._overtime} h")
                continue
            over = d < now.date() or (d == now.date() and now.time() > roster._shift._time_end)
            if not over:
                print(f"  PENDING  {name}: shift not finished yet")
            elif any(i._incident_type == "Missed clock in/out" and i._date == d
                     for i in e._disciplinary_incidents):
                print(f"  FLAGGED  {name}: incident already logged")
            else:
                inc = att.check_missing(self.nid("INC"))
                inc._logged_by = mgr
                mgr._logged_incidents.append(inc)
                audit(user, inc._incident_id, "LOG_INCIDENT", "", f"{e._employee_id}: missed clock in/out")
                print(f"  FLAGGED  {name}: missing clock-in/out, incident {inc._incident_id} logged")

    def schedule_menu(self, user, mgr):
        run_menu("Scheduled reports", [
            ("Configure a schedule", lambda: self.configure_schedule(user, mgr)),
            ("Run schedules that are due", lambda: self.run_schedules(mgr)),
            ("List my schedules", lambda: [print(f"  {s._schedule_id} {s._report_type.value} "
                                                  f"{s._frequency.value} next {s._next_run_date} "
                                                  f"-> {', '.join(s._recipient_email)}")
                                           for s in mgr._report_schedules]),
        ])

    def configure_schedule(self, user, mgr):
        rtype = pick("Report type", list(ReportType), lambda r: r.value.title())
        freq = rtype and pick("Frequency", list(Frequency), lambda f: f.value.title())
        if not freq:
            return
        emails = [x.strip() for x in ask("Recipient emails (comma separated)").split(",")]
        first_run = ask_date("First run date", "today")
        if rtype == ReportType.ACCOUNTING:
            self.step_up(user)
        schedule = ReportSchedule(self.nid("SCH"), rtype, freq, emails, first_run,
                                  rtype == ReportType.ACCOUNTING)
        mgr.schedule_report(schedule)
        audit(user, schedule._schedule_id, "SCHEDULE_REPORT", "", f"{rtype.value} {freq.value}")
        print("Schedule saved.")

    def run_schedules(self, mgr):
        ran = 0
        for s in mgr._report_schedules:
            report = s.run_scheduled(date.today())
            if report is not None:
                ran += 1
                msg = s._email_queue[-1]
                print(f"  Emailed '{msg['subject']}' to {', '.join(msg['recipients'])}")
        print(f"{ran} schedule(s) ran.")

    # ================================================================ EMPLOYEE
    def employee_menu(self, user, emp):
        run_menu(f"Employee - {emp._first_name}", [
            ("My profile", lambda: self.view_profile(user, emp)),
            ("My upcoming shifts", lambda: self.my_shifts(emp)),
            ("Clock in", lambda: self.clock_in(emp)),
            ("Clock out", lambda: self.clock_out(emp)),
            ("My attendance history", lambda: self.my_attendance(emp)),
            ("Submit a leave request", lambda: self.submit_leave(emp)),
            ("My leave balance and requests", lambda: self.my_leave(emp)),
        ], back="Back / Log out")

    def my_shifts(self, emp):
        rows = sorted((r for r in emp._shift_rosters if r._date >= date.today()), key=lambda r: r._date)
        if not rows:
            print("  No upcoming shifts.")
        for r in rows[:14]:
            what = ("UNAVAILABLE (leave)" if r._is_unavailable
                    else f"{r._shift._shift_type.value.title()} {r._shift._time_start:%H:%M}-{r._shift._time_end:%H:%M}")
            print(f"  {r._date:%a %Y-%m-%d}  {what}")

    def clock_in(self, emp):
        d = date.today()
        roster = next((r for r in emp._shift_rosters
                       if r._date == d and r._shift and not r._is_unavailable), None)
        if roster is None:
            raise ValueError("You have no shift assigned today")
        att = next((a for a in emp._attendance_records if a._date == d), None)
        if att is not None and att._clock_in is not None:
            raise ValueError("You have already clocked in today")
        when = ask_time("Clock-in time")
        if att is None:
            att = Attendance(self.nid("ATT"), d, None, None, None, 0.0)
            att._employee, att._shift_roster = emp, roster
            emp._attendance_records.append(att)
        att.clock_in(when)

    def clock_out(self, emp):
        att = next((a for a in emp._attendance_records
                    if a._date == date.today() and a._clock_in is not None), None)
        if att is None:
            raise ValueError("You have not clocked in today")
        att.clock_out(ask_time("Clock-out time"))

    def my_attendance(self, emp):
        if not emp._attendance_records:
            print("  No attendance records.")
        for a in sorted(emp._attendance_records, key=lambda a: a._date):
            cin = f"{a._clock_in:%H:%M}" if a._clock_in else "--:--"
            cout = f"{a._clock_out:%H:%M}" if a._clock_out else "--:--"
            status = a._working_status.value if a._working_status else "-"
            print(f"  {a._date}  in {cin}  out {cout}  {status}  OT {a._overtime} h")

    def submit_leave(self, emp):
        ltype = pick("Leave type", list(LeaveType), lambda t: t.value.title())
        if ltype is None:
            return
        start, end = ask_date("Start date"), ask_date("End date")
        cls = {LeaveType.ANNUAL: AnnualLeave, LeaveType.SICK: SickLeave,
               LeaveType.UNPAID: UnpaidLeave}[ltype]
        req = cls(self.nid("LR"), ltype, start, end, LeaveStatus.PENDING, date.today())
        req._employee = emp
        req._leave_balance = emp._leave_balances[-1] if emp._leave_balances else None
        if req.get_day_count() <= 0:
            raise ValueError("End date must be after start date")
        if ltype == LeaveType.ANNUAL and (req._leave_balance is None
                                          or not req._leave_balance.check_balance(req.get_day_count())):
            raise ValueError("Insufficient annual leave balance")
        req.submit()
        if emp._supervisor is None:
            print("  Note: you have no supervisor yet; HR must assign one before this can be reviewed.")

    def my_leave(self, emp):
        for b in emp._leave_balances:
            print(f"  {b._year}: {b.get_remaining()} day(s) left of {b._accrued_days}")
        for r in emp._leave_requests:
            print(f"  {r._request_id} {r._leave_type.value.title()} {r._start_date} to "
                  f"{r._end_date}: {r._status.value}")


def main():
    """Entry point: builds the system (with seed data) and starts the login screen."""
    app = EMSApp()
    app.run()


if __name__ == "__main__":
    main()