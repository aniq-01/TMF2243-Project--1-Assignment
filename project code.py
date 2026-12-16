"""Employee Management System (EMS) — Combined Domain Models."""
from __future__ import annotations

from abc import ABC
from datetime import date, datetime, time, timedelta
from enum import Enum

# for mfa
import uuid

# for password hashing
import hashlib 
import hmac
import secrets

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
    def __init__(self, user_id: str, email: str):
        super().__init__(user_id, email)
        self._managed_employees: list[Employee] = []        # manages 0..*
        self._managed_departments: list[Department] = []    # manages 0..*
        self._review_cycles: list[ReviewCycle] = []         # configures 0..*
        self._reports: list[Report] = []                    # generates 0..*

    def create_employee_profile(self):
        pass

    def update_employee_profile(self):
        pass

    def manage_employee_status(self):
        pass

    def manage_role(self):
        pass

    def manage_hierarchy(self):
        pass

    def manage_documentation(self):
        pass

    def designate_supervisor(self):
        pass

    def configure_review_cycle(self):
        pass

    def generate_report(self):
        pass

    def export_report(self):
        pass


class SuperAdministrator(AuthorisedHRPersonnel):
    def __init__(self, user_id: str, email: str):
        super().__init__(user_id, email)
        self._assigned_roles: list[AccessRole] = []  # assigns 0..*

    def manage_access_role(self):
        pass

    def modify_permission(self):
        pass

    def restrict_manager_salary_access(self):
        pass

    def reset_user_password(self):
        pass

    def view_audit_log(self):  # <<views>> Audit
        pass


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

    def update_information(self):
        pass


class DocumentAlert:
    def __init__(self, alert_id: str, alert_date: date, is_sent: bool):
        self._alert_id = alert_id
        self._alert_date = alert_date
        self._is_sent = is_sent

    def set_expiry_alert(self):
        pass

    def send_alert(self):
        pass


class Document:
    def __init__(self, doc_id: str, doc_type: str, file_name: str, upload_date: date, expiry_date: date):
        self._doc_id = doc_id
        self._doc_type = doc_type
        self._file_name = file_name
        self._upload_date = upload_date
        self._expiry_date = expiry_date
        self._alert: DocumentAlert | None = None    # triggers 0..1 (composition)

    def upload(self):
        pass

    def set_expiry(self):
        pass

    def is_expiring_soon(self):
        pass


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

    def view_profile(self):
        pass


# ==============================================================================
# Role & Hierarchy Module
# ==============================================================================


class Department:
    def __init__(self, department_id: str, department_name: str):
        self._department_id = department_id
        self._department_name = department_name
        self._employees: list[Employee] = []                   # groups 0..*
        self._managed_by: AuthorisedHRPersonnel | None = None  # managed by 1

    def add_employee(self):
        pass

    def remove_employee(self):
        pass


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

    def manage_leave(self):
        pass

    def manage_shift(self):
        pass

    def log_performance(self):
        pass

    def log_disciplinary_incident(self):
        pass

    def schedule_report(self):
        pass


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

    def get_food_safety_status(self):
        pass


# ==============================================================================
# Shift & Schedule Module
# ==============================================================================


class Shift:
    def __init__(self, shift_id: str, shift_type: ShiftType, time_start: time, time_end: time):
        self._shift_id = shift_id
        self._shift_type = shift_type
        self._time_start = time_start
        self._time_end = time_end
        self._rosters: list[ShiftRoster] = []            # defines 0..*
        self._coverage_alerts: list[CoverageAlert] = []  # raised for 0..*

    def get_duration(self):
        pass


class ShiftRoster:
    def __init__(self, roster_id: str, roster_date: date, is_override: bool, is_unavailable: bool):
        self._roster_id = roster_id
        self._date = roster_date
        self._is_override = is_override
        self._is_unavailable = is_unavailable
        self._shift: Shift | None = None              # defined by 1
        self._employee: Employee | None = None        # scheduled employee 1
        self._assigned_by: Manager | None = None      # assigned by 1

    def manage_shift(self):
        pass

    def validate_shift(self):
        pass

    def check_coverage(self):  # <<create>> CoverageAlert
        pass

    def view_shift_roster(self):
        pass


class CoverageAlert:
    def __init__(
        self,
        alert_id: str,
        alert_date: date,
        shift_type: ShiftType,
        missing_role: str,
        message: str,
    ):
        self._alert_id = alert_id
        self._date = alert_date
        self._shift_type = shift_type
        self._missing_role = missing_role
        self._message = message
        self._shift: Shift | None = None              # raised for 1
        self._managers: list[Manager] = []            # notifies 1..*

    def trigger_alert(self):
        pass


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

    def clock_in(self):
        pass

    def clock_out(self):
        pass

    def flag_late(self):
        pass

    def calculate_overtime(self):
        pass


class LeaveBalance:
    def __init__(self, balance_id: str, accrued_days: int, used_days: int, year: int):
        self._balance_id = balance_id
        self._accrued_days = accrued_days
        self._used_days = used_days
        self._year = year
        self._employee: Employee | None = None            # owned by 1

    def check_balance(self):
        pass

    def deduct_days(self):
        pass

    def get_remaining(self):
        pass

    def reset_annual_days(self):
        pass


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
        pass

    def approve(self):
        pass

    def reject(self):
        pass

    def modify(self):
        pass

    def get_day_count(self):
        pass


# ==============================================================================
# Disciplinary & Performance Module
# ==============================================================================


class PerformanceScore:
    def __init__(self, criteria: str, score: int):
        self._criteria = criteria
        self._score = score

    def get_score(self):
        pass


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
        pass

    def add_score(self):
        pass

    def calculate_overall(self):
        pass


class ReviewCycle:
    def __init__(self, cycle_id: str, cycle_type: CycleType, start_date: date, end_date: date):
        self._cycle_id = cycle_id
        self._cycle_type = cycle_type
        self._start_date = start_date
        self._end_date = end_date
        self._reviews: list[PerformanceReview] = []               # contains 0..*
        self._configured_by: AuthorisedHRPersonnel | None = None  # configured by 1

    def configure_cycle(self):
        pass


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
        pass

    def upload_acknowledgement(self):
        pass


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
        pass


# ==============================================================================
# Reporting Module
# ==============================================================================


class Report(ABC):
    """Abstract base class for reports."""

    def __init__(self, report_id: str, period_start: date, period_end: date, generated_date: date):
        self._report_id = report_id
        self._period_start = period_start
        self._period_end = period_end
        self._generated_date = generated_date
        self._generated_by: AuthorisedHRPersonnel | None = None  # generated by 1
        self._schedule: ReportSchedule | None = None             # produced by 0..1

    def generate(self):
        pass

    def save(self):
        pass

    def export_pdf(self):
        pass

    def export_csv(self):
        pass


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

    def get_salary_details(self):
        pass

    def calculate_total(self):
        pass

    def calculate_role_cost(self):
        pass

    def calculate_shift_cost(self):
        pass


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

    def build_matrix(self):
        pass

    def calculate_headcount(self):
        pass

    def calculate_distribution_role(self):
        pass

    def calculate_distribution_shift(self):
        pass


class ReportSchedule:
    def __init__(
        self,
        schedule_id: str,
        report_type: ReportType,
        frequency: Frequency,
        recipient_email: list[str],
        next_run_date: date,
        includes_accounting: bool,
    ):
        self._schedule_id = schedule_id
        self._report_type = report_type
        self._frequency = frequency
        self._recipient_email = recipient_email
        self._next_run_date = next_run_date
        self._includes_accounting = includes_accounting
        self._configured_by: Manager | None = None        # configured by 1
        self._reports: list[Report] = []                  # produces 0..*

    def configure(self):
        pass

    def run_scheduled(self):
        pass

    def send_email(self):
        pass
