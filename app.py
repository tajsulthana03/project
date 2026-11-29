
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_file,
    abort,
    render_template_string
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename

import pymysql
import os
import hashlib
import uuid
from functools import wraps

from db import get_db_connection


# ============================================================
# APP CONFIGURATION
# ============================================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECUREDOC_SECRET_KEY",
    "securedoc_secret_key_2026"
)

app.config["UPLOAD_FOLDER"] = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "uploads"
)

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

os.makedirs(
    app.config["UPLOAD_FOLDER"],
    exist_ok=True
)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def calculate_sha256(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        while True:

            chunk = file.read(8192)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


def login_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if "user_id" not in session:

            flash("Please login first.")

            return redirect(
                url_for("login")
            )

        return function(*args, **kwargs)

    return decorated_function


def role_required(*allowed_roles):

    def decorator(function):

        @wraps(function)
        def decorated_function(*args, **kwargs):

            if "user_id" not in session:

                flash("Please login first.")

                return redirect(
                    url_for("login")
                )

            if session.get("role") not in allowed_roles:

                flash(
                    "You do not have permission to access this page."
                )

                return redirect(
                    url_for("dashboard")
                )

            return function(*args, **kwargs)

        return decorated_function

    return decorator


def get_current_user():

    user_id = session.get("user_id")

    if not user_id:
        return None

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                id,
                username,
                email,
                role,
                account_status,
                station_id
            FROM users
            WHERE id = %s
            LIMIT 1
            """,
            (user_id,)
        )

        return cursor.fetchone()

    except Exception as e:

        print("GET USER ERROR:", e)

        return None

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


def write_audit_log(
    user_id,
    action,
    entity_type,
    entity_id,
    details
):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO audit_logs
            (
                user_id,
                action,
                entity_type,
                entity_id,
                details
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                user_id,
                action,
                entity_type,
                entity_id,
                details
            )
        )

        connection.commit()

    except Exception as e:

        print("AUDIT LOG ERROR:", e)

        if connection:
            connection.rollback()

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# HOME
# ============================================================

@app.route("/")
def index():

    if "user_id" in session:

        return redirect(
            url_for("dashboard")
        )

    return redirect(
        url_for("login")
    )


# ============================================================
# LOGIN
# ============================================================

@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if request.method == "POST":

        username = request.form.get(
            "username",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        if not username or not password:

            flash(
                "Username and password are required."
            )

            return redirect(
                url_for("login")
            )

        connection = None
        cursor = None

        try:

            connection = get_db_connection()
            cursor = connection.cursor()

            cursor.execute(
                """
                SELECT
                    id,
                    username,
                    email,
                    password_hash,
                    role,
                    account_status,
                    station_id
                FROM users
                WHERE username = %s
                LIMIT 1
                """,
                (username,)
            )

            user = cursor.fetchone()

            if not user:

                flash(
                    "Invalid username or password."
                )

                return redirect(
                    url_for("login")
                )

            if not check_password_hash(
                user["password_hash"],
                password
            ):

                flash(
                    "Invalid username or password."
                )

                return redirect(
                    url_for("login")
                )

            if user["account_status"] != "approved":

                flash(
                    "Your account is waiting for admin approval."
                )

                return redirect(
                    url_for("login")
                )

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["station_id"] = user["station_id"]

            write_audit_log(
                user["id"],
                "LOGIN",
                "USER",
                user["id"],
                f"User {user['username']} logged in"
            )

            return redirect(
                url_for("dashboard")
            )

        except Exception as e:

            print("LOGIN ERROR:", e)

            flash(
                "Login failed: " + str(e)
            )

            return redirect(
                url_for("login")
            )

        finally:

            if cursor:
                cursor.close()

            if connection:
                connection.close()

    return render_template("login.html")


# ============================================================
# LOGOUT
# ============================================================

@app.route("/logout")
def logout():

    user_id = session.get("user_id")

    username = session.get(
        "username",
        "Unknown"
    )

    if user_id:

        write_audit_log(
            user_id,
            "LOGOUT",
            "USER",
            user_id,
            f"User {username} logged out"
        )

    session.clear()

    flash(
        "You have been logged out."
    )

    return redirect(
        url_for("login")
    )


# ============================================================
# REGISTER
# ============================================================

@app.route(
    "/register",
    methods=["GET", "POST"]
)
def register():

    if request.method == "POST":

        username = request.form.get(
            "username",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        if not username or not email or not password:

            flash(
                "All fields are required."
            )

            return redirect(
                url_for("register")
            )

        connection = None
        cursor = None

        try:

            connection = get_db_connection()
            cursor = connection.cursor()

            cursor.execute(
                """
                SELECT id
                FROM users
                WHERE username = %s
                   OR email = %s
                LIMIT 1
                """,
                (
                    username,
                    email
                )
            )

            existing = cursor.fetchone()

            if existing:

                flash(
                    "Username or email already exists."
                )

                return redirect(
                    url_for("register")
                )

            password_hash = generate_password_hash(
                password
            )

            cursor.execute(
                """
                INSERT INTO users
                (
                    username,
                    email,
                    password_hash,
                    role,
                    account_status
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    'investigator',
                    'pending'
                )
                """,
                (
                    username,
                    email,
                    password_hash
                )
            )

            connection.commit()

            flash(
                "Registration successful. "
                "Please wait for admin approval."
            )

            return redirect(
                url_for("login")
            )

        except Exception as e:

            if connection:
                connection.rollback()

            print(
                "REGISTER ERROR:",
                e
            )

            flash(
                "Registration failed: " + str(e)
            )

            return redirect(
                url_for("register")
            )

        finally:

            if cursor:
                cursor.close()

            if connection:
                connection.close()

    return render_template(
        "register.html"
    )
    # ============================================================
# APPROVE USER
# ============================================================

@app.route(
    "/approve-user/<int:user_id>",
    methods=["GET"]
)
@login_required
@role_required(
    "super_admin",
    "admin"
)
def approve_user(user_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            UPDATE users
            SET account_status = 'approved'
            WHERE id = %s
              AND account_status = 'pending'
            """,
            (user_id,)
        )

        connection.commit()

        flash(
            "User approved successfully."
        )

        return redirect(
            url_for("manage_users")
        )

    except Exception as e:

        if connection:
            connection.rollback()

        print(
            "APPROVE USER ERROR:",
            e
        )

        flash(
            "Unable to approve user: " + str(e)
        )

        return redirect(
            url_for("manage_users")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# ============================================================
# APPROVED USERS
# ============================================================

@app.route("/approved-users")
@login_required
@role_required(
    "super_admin",
    "admin"
)
def approved_users():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        current_user = get_current_user()

        # ----------------------------------------------------
        # SUPER ADMIN
        # ----------------------------------------------------

        if current_user["role"] == "super_admin":

            cursor.execute(
                """
                SELECT
                    u.id,
                    u.username,
                    u.email,
                    u.role,
                    u.account_status,
                    u.station_id,
                    ps.station_name
                FROM users u
                LEFT JOIN police_stations ps
                    ON u.station_id = ps.station_id
                WHERE u.role != 'super_admin'
                  AND u.account_status = 'approved'
                ORDER BY u.id DESC
                """
            )

        # ----------------------------------------------------
        # ADMIN
        # ----------------------------------------------------

        else:

            cursor.execute(
                """
                SELECT
                    u.id,
                    u.username,
                    u.email,
                    u.role,
                    u.account_status,
                    u.station_id,
                    ps.station_name
                FROM users u
                LEFT JOIN police_stations ps
                    ON u.station_id = ps.station_id
                WHERE u.role != 'super_admin'
                  AND u.account_status = 'approved'
                  AND (
                        u.station_id = %s
                        OR u.station_id IS NULL
                  )
                ORDER BY u.id DESC
                """,
                (
                    current_user["station_id"],
                )
            )

        users = cursor.fetchall()

        return render_template(
            "approved_users.html",
            users=users
        )

    except Exception as e:

        print(
            "APPROVED USERS ERROR:",
            e
        )

        flash(
            "Unable to load approved users: " + str(e)
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# ============================================================
# DASHBOARD
# ============================================================

@app.route("/dashboard")
@login_required
def dashboard():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        pending_users = 0
        total_cases = 0
        total_documents = 0

        # ====================================================
        # PENDING USERS
        # ====================================================

        if role in [
            "super_admin",
            "admin"
        ]:

            cursor.execute(
                """
                SELECT COUNT(*) AS total
                FROM users
                WHERE account_status = 'pending'
                """
            )

            result = cursor.fetchone()

            if result:
                pending_users = result["total"]

        # ====================================================
        # CASE COUNT
        # ====================================================

        if role in [
            "super_admin",
            "admin"
        ]:

            cursor.execute(
                """
                SELECT COUNT(*) AS total
                FROM cases
                """
            )

        else:

            cursor.execute(
                """
                SELECT COUNT(DISTINCT c.case_id) AS total
                FROM cases c
                INNER JOIN case_assignments ca
                    ON c.case_id = ca.case_id
                WHERE ca.user_id = %s
                  AND (
                        ca.can_read = 1
                        OR ca.can_write = 1
                  )
                """,
                (user_id,)
            )

        result = cursor.fetchone()

        if result:
            total_cases = result["total"]

        # ====================================================
        # DOCUMENT COUNT
        # ====================================================

        if role in [
            "super_admin",
            "admin"
        ]:

            cursor.execute(
                """
                SELECT COUNT(*) AS total
                FROM documents
                """
            )

        else:

            cursor.execute(
                """
                SELECT COUNT(DISTINCT d.document_id) AS total
                FROM documents d
                INNER JOIN document_permissions dp
                    ON d.document_id = dp.document_id
                WHERE dp.user_id = %s
                  AND (
                        dp.can_read = 1
                        OR dp.can_write = 1
                  )
                """,
                (user_id,)
            )

        result = cursor.fetchone()

        if result:
            total_documents = result["total"]

        return render_template(
            "dashboard.html",
            pending_users=pending_users,
            total_cases=total_cases,
            total_documents=total_documents
        )

    except Exception as e:

        print(
            "DASHBOARD ERROR:",
            e
        )

        flash(
            "Dashboard error: " + str(e)
        )

        return render_template(
            "dashboard.html",
            pending_users=0,
            total_cases=0,
            total_documents=0
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# CASE MANAGEMENT
# ============================================================

@app.route(
    "/cases",
    methods=["GET", "POST"]
)
@role_required(
    "super_admin",
    "admin",
    "investigator",
    "forensic_officer"
)
def cases():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")
        station_id = session.get("station_id")

        if request.method == "POST":

            case_number = request.form.get(
                "case_number",
                ""
            ).strip()

            title = request.form.get(
                "title",
                ""
            ).strip()

            description = request.form.get(
                "description",
                ""
            ).strip()

            status = request.form.get(
                "status",
                "Open"
            ).strip()

            if not case_number:

                flash(
                    "Case number is required."
                )

                return redirect(
                    url_for("cases")
                )

            if not title:

                flash(
                    "Case title is required."
                )

                return redirect(
                    url_for("cases")
                )

            if role != "super_admin" and not station_id:

                flash(
                    "Your account is not assigned "
                    "to a police station."
                )

                return redirect(
                    url_for("dashboard")
                )

            cursor.execute(
                """
                SELECT case_id
                FROM cases
                WHERE case_number = %s
                LIMIT 1
                """,
                (case_number,)
            )

            existing_case = cursor.fetchone()

            if existing_case:

                flash(
                    "This case number already exists."
                )

                return redirect(
                    url_for("cases")
                )

            cursor.execute(
                """
                INSERT INTO cases
                (
                    case_number,
                    title,
                    description,
                    status,
                    created_by,
                    station_id
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s
                )
                """,
                (
                    case_number,
                    title,
                    description,
                    status,
                    user_id,
                    station_id
                )
            )

            case_id = cursor.lastrowid

            cursor.execute(
                """
                INSERT INTO case_assignments
                (
                    user_id,
                    case_id,
                    can_read,
                    can_write,
                    assigned_by
                )
                VALUES
                (
                    %s,
                    %s,
                    1,
                    1,
                    %s
                )
                """,
                (
                    user_id,
                    case_id,
                    user_id
                )
            )

            cursor.execute(
                """
                INSERT INTO audit_logs
                (
                    user_id,
                    action,
                    entity_type,
                    entity_id,
                    details
                )
                VALUES
                (
                    %s,
                    'CREATE',
                    'CASE',
                    %s,
                    %s
                )
                """,
                (
                    user_id,
                    case_id,
                    f"Created case {case_number} - {title}"
                )
            )

            connection.commit()

            flash(
                f"Case {case_number} created successfully."
            )

            return redirect(
                url_for("cases")
            )

        if role == "super_admin":

            cursor.execute(
                """
                SELECT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.description,
                    c.status,
                    c.station_id,
                    c.created_by,
                    ps.station_name
                FROM cases c
                LEFT JOIN police_stations ps
                    ON c.station_id = ps.station_id
                ORDER BY c.case_id DESC
                """
            )

        elif role == "admin":

            cursor.execute(
                """
                SELECT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.description,
                    c.status,
                    c.station_id,
                    c.created_by,
                    ps.station_name
                FROM cases c
                LEFT JOIN police_stations ps
                    ON c.station_id = ps.station_id
                ORDER BY c.case_id DESC
                """
            )

        else:

            cursor.execute(
                """
                SELECT DISTINCT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.description,
                    c.status,
                    c.station_id,
                    c.created_by,
                    ps.station_name,
                    ca.can_read,
                    ca.can_write
                FROM cases c
                INNER JOIN case_assignments ca
                    ON c.case_id = ca.case_id
                LEFT JOIN police_stations ps
                    ON c.station_id = ps.station_id
                WHERE ca.user_id = %s
                  AND (
                        ca.can_read = 1
                        OR ca.can_write = 1
                  )
                ORDER BY c.case_id DESC
                """,
                (user_id,)
            )

        existing_cases = cursor.fetchall()

        print(
            "CASES:",
            existing_cases
        )

        return render_template(
            "cases.html",
            cases=existing_cases
        )

    except Exception as e:

        if connection:
            connection.rollback()

        print(
            "CASE ERROR:",
            e
        )

        flash(
            "Case operation failed: " + str(e)
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# VIEW CASES / SEARCH & RETRIEVAL
# ============================================================

@app.route("/view-cases")
@login_required
def view_cases():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        # ====================================================
        # ADMIN / SUPER ADMIN
        # ====================================================

        if role in [
            "super_admin",
            "admin"
        ]:

            cursor.execute(
                """
                SELECT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.description,
                    c.status,
                    c.station_id,
                    c.created_by,
                    ps.station_name
                FROM cases c
                LEFT JOIN police_stations ps
                    ON c.station_id = ps.station_id
                ORDER BY c.case_id DESC
                """
            )

        # ====================================================
        # OTHER USERS
        # ====================================================

        else:

            cursor.execute(
                """
                SELECT DISTINCT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.description,
                    c.status,
                    c.station_id,
                    c.created_by,
                    ps.station_name
                FROM cases c

                INNER JOIN case_assignments ca
                    ON c.case_id = ca.case_id

                LEFT JOIN police_stations ps
                    ON c.station_id = ps.station_id

                WHERE ca.user_id = %s
                  AND (
                        ca.can_read = 1
                        OR ca.can_write = 1
                  )

                ORDER BY c.case_id DESC
                """,
                (user_id,)
            )

        cases_list = cursor.fetchall()

        return render_template(
            "view_cases.html",
            cases=cases_list
        )

    except Exception as e:

        print(
            "VIEW CASES ERROR:",
            str(e)
        )

        flash(
            "Unable to load case search."
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# CASE DETAILS
# ============================================================

@app.route("/case/<int:case_id>")
@login_required
def case_details(case_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        cursor.execute(
            """
            SELECT
                c.*,
                ps.station_name
            FROM cases c
            LEFT JOIN police_stations ps
                ON c.station_id = ps.station_id
            WHERE c.case_id = %s
            LIMIT 1
            """,
            (case_id,)
        )

        case = cursor.fetchone()

        if not case:

            flash(
                "Case not found."
            )

            return redirect(
                url_for("cases")
            )

        if role not in [
            "super_admin",
            "admin"
        ]:

            cursor.execute(
                """
                SELECT
                    can_read,
                    can_write
                FROM case_assignments
                WHERE user_id = %s
                  AND case_id = %s
                LIMIT 1
                """,
                (
                    user_id,
                    case_id
                )
            )

            permission = cursor.fetchone()

            if not permission or (
                permission["can_read"] != 1
                and permission["can_write"] != 1
            ):

                flash(
                    "You do not have access to this case."
                )

                return redirect(
                    url_for("cases")
                )

        cursor.execute(
            """
            SELECT
                d.*,
                u.username AS uploaded_by_name
            FROM documents d
            LEFT JOIN users u
                ON d.uploaded_by = u.id
            WHERE d.case_id = %s
            ORDER BY d.document_id DESC
            """,
            (case_id,)
        )

        documents = cursor.fetchall()

        return render_template(
            "case_details.html",
            case=case,
            documents=documents
        )

    except Exception as e:

        print(
            "CASE DETAILS ERROR:",
            e
        )

        flash(
            "Unable to open case."
        )

        return redirect(
            url_for("cases")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# ASSIGN CASE TO USER
# ============================================================

@app.route(
    "/assign-case/<int:user_id>",
    methods=["GET", "POST"]
)
@role_required(
    "super_admin",
    "admin"
)
def assign_case(user_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        current_role = session.get("role")
        current_station = session.get("station_id")

        cursor.execute(
            """
            SELECT
                u.id,
                u.username,
                u.email,
                u.role,
                u.station_id,
                u.account_status,
                ps.station_name
            FROM users u
            LEFT JOIN police_stations ps
                ON u.station_id = ps.station_id
            WHERE u.id = %s
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:

            flash("User not found.")

            return redirect(
                url_for("manage_users")
            )

        if current_role == "admin":

            if user["station_id"] != current_station:

                flash(
                    "You can only assign cases to users "
                    "from your own police station."
                )

                return redirect(
                    url_for("manage_users")
                )

        if current_role == "super_admin":

            cursor.execute(
                """
                SELECT
                    case_id,
                    case_number,
                    title,
                    description,
                    status,
                    station_id,
                    created_by,
                    created_at
                FROM cases
                ORDER BY case_id DESC
                """
            )

        else:

            cursor.execute(
                """
                SELECT
                    case_id,
                    case_number,
                    title,
                    description,
                    status,
                    station_id,
                    created_by,
                    created_at
                FROM cases
                WHERE station_id = %s
                ORDER BY case_id DESC
                """,
                (current_station,)
            )

        cases_list = cursor.fetchall()

        if request.method == "POST":

            case_id = request.form.get(
                "case_id"
            )

            can_read = (
                1
                if request.form.get("can_read")
                else 0
            )

            can_write = (
                1
                if request.form.get("can_write")
                else 0
            )

            if can_write:
                can_read = 1

            if not case_id:

                flash(
                    "Please select a case."
                )

                return redirect(
                    url_for(
                        "assign_case",
                        user_id=user_id
                    )
                )

            cursor.execute(
                """
                SELECT
                    case_id,
                    case_number,
                    title,
                    station_id
                FROM cases
                WHERE case_id = %s
                """,
                (case_id,)
            )

            selected_case = cursor.fetchone()

            if not selected_case:

                flash(
                    "Selected case does not exist."
                )

                return redirect(
                    url_for(
                        "assign_case",
                        user_id=user_id
                    )
                )

            if current_role == "admin":

                if selected_case["station_id"] != current_station:

                    flash(
                        "You can only assign cases from "
                        "your own police station."
                    )

                    return redirect(
                        url_for(
                            "assign_case",
                            user_id=user_id
                        )
                    )

            if current_role == "admin":

                if user["station_id"] != current_station:

                    flash(
                        "User does not belong to your "
                        "police station."
                    )

                    return redirect(
                        url_for(
                            "assign_case",
                            user_id=user_id
                        )
                    )

            cursor.execute(
                """
                SELECT assignment_id
                FROM case_assignments
                WHERE user_id = %s
                  AND case_id = %s
                """,
                (
                    user_id,
                    case_id
                )
            )

            existing_assignment = cursor.fetchone()

            if existing_assignment:

                cursor.execute(
                    """
                    UPDATE case_assignments
                    SET
                        can_read = %s,
                        can_write = %s,
                        assigned_by = %s
                    WHERE assignment_id = %s
                    """,
                    (
                        can_read,
                        can_write,
                        session.get("user_id"),
                        existing_assignment["assignment_id"]
                    )
                )

                action_text = "updated"

            else:

                cursor.execute(
                    """
                    INSERT INTO case_assignments
                    (
                        user_id,
                        case_id,
                        can_read,
                        can_write,
                        assigned_by
                    )
                    VALUES
                    (
                        %s,
                        %s,
                        %s,
                        %s,
                        %s
                    )
                    """,
                    (
                        user_id,
                        case_id,
                        can_read,
                        can_write,
                        session.get("user_id")
                    )
                )

                action_text = "assigned"

            connection.commit()

            write_audit_log(
                session.get("user_id"),
                "CASE_PERMISSION_" + action_text.upper(),
                "CASE",
                case_id,
                f"Case {selected_case['case_number']} "
                f"{action_text} to user {user['username']} "
                f"(Read={can_read}, Write={can_write})"
            )

            flash(
                f"Case {selected_case['case_number']} "
                f"successfully {action_text} to "
                f"{user['username']}."
            )

            return redirect(
                url_for("manage_users")
            )

        return render_template(
            "assign_case.html",
            user=user,
            cases=cases_list
        )

    except Exception as e:

        if connection:
            connection.rollback()

        print(
            "ASSIGN CASE ERROR:",
            repr(e)
        )

        flash(
            "Unable to assign case."
        )

        return redirect(
            url_for("manage_users")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# UPLOAD DOCUMENT
# ============================================================

@app.route(
    "/upload-document",
    methods=["GET", "POST"]
)
@role_required(
    "super_admin",
    "admin",
    "investigator",
    "forensic_officer"
)
def upload_document():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")
        station_id = session.get("station_id")

        if request.method == "POST":

            case_id = request.form.get(
                "case_id"
            )

            document_type = request.form.get(
                "document_type",
                ""
            ).strip()

            uploaded_file = request.files.get(
                "document"
            )

            if not case_id:

                flash(
                    "Please select a case."
                )

                return redirect(
                    url_for("upload_document")
                )

            if (
                not uploaded_file
                or not uploaded_file.filename
            ):

                flash(
                    "Please select a document."
                )

                return redirect(
                    url_for("upload_document")
                )

            cursor.execute(
                """
                SELECT
                    case_id,
                    case_number,
                    title,
                    station_id
                FROM cases
                WHERE case_id = %s
                LIMIT 1
                """,
                (case_id,)
            )

            case = cursor.fetchone()

            if not case:

                flash(
                    "Selected case does not exist."
                )

                return redirect(
                    url_for("upload_document")
                )

            allowed = False

            if role in [
                "super_admin",
                "admin"
            ]:

                allowed = True

            else:

                cursor.execute(
                    """
                    SELECT
                        can_read,
                        can_write
                    FROM case_assignments
                    WHERE user_id = %s
                      AND case_id = %s
                    LIMIT 1
                    """,
                    (
                        user_id,
                        case_id
                    )
                )

                assignment = cursor.fetchone()

                if assignment:

                    allowed = (
                        assignment["can_write"] == 1
                    )

            if not allowed:

                flash(
                    "You do not have write permission "
                    "for this case."
                )

                return redirect(
                    url_for("upload_document")
                )

            original_filename = secure_filename(
                uploaded_file.filename
            )

            if not original_filename:

                flash(
                    "Invalid file name."
                )

                return redirect(
                    url_for("upload_document")
                )

            unique_filename = (
                str(uuid.uuid4())
                + "_"
                + original_filename
            )

            file_path = os.path.join(
                app.config["UPLOAD_FOLDER"],
                unique_filename
            )

            uploaded_file.save(
                file_path
            )

            file_hash = calculate_sha256(
                file_path
            )

            cursor.execute(
                """
                SELECT
                    document_id,
                    file_name,
                    case_id
                FROM documents
                WHERE sha256_hash = %s
                LIMIT 1
                """,
                (file_hash,)
            )

            duplicate = cursor.fetchone()

            if duplicate:

                try:
                    os.remove(file_path)
                except Exception:
                    pass

                cursor.execute(
                    """
                    INSERT INTO audit_logs
                    (
                        user_id,
                        action,
                        entity_type,
                        entity_id,
                        details
                    )
                    VALUES
                    (
                        %s,
                        'DUPLICATE',
                        'DOCUMENT',
                        %s,
                        %s
                    )
                    """,
                    (
                        user_id,
                        duplicate["document_id"],
                        f"Duplicate upload attempt: "
                        f"{original_filename}"
                    )
                )

                connection.commit()

                flash(
                    "Duplicate document detected. "
                    "This file already exists."
                )

                return redirect(
                    url_for("upload_document")
                )

            cursor.execute(
                """
                INSERT INTO documents
                (
                    case_id,
                    file_name,
                    file_path,
                    document_type,
                    sha256_hash,
                    uploaded_by
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s
                )
                """,
                (
                    case_id,
                    original_filename,
                    unique_filename,
                    document_type,
                    file_hash,
                    user_id
                )
            )

            document_id = cursor.lastrowid

            cursor.execute(
                """
                INSERT INTO document_permissions
                (
                    document_id,
                    user_id,
                    can_read,
                    can_write
                )
                VALUES
                (
                    %s,
                    %s,
                    1,
                    1
                )
                """,
                (
                    document_id,
                    user_id
                )
            )

            cursor.execute(
                """
                INSERT INTO audit_logs
                (
                    user_id,
                    action,
                    entity_type,
                    entity_id,
                    details
                )
                VALUES
                (
                    %s,
                    'UPLOAD',
                    'DOCUMENT',
                    %s,
                    %s
                )
                """,
                (
                    user_id,
                    document_id,
                    f"Uploaded {original_filename} "
                    f"to case {case['case_number']}"
                )
            )

            connection.commit()

            flash(
                "Document uploaded successfully."
            )

            return redirect(
                url_for("upload_document")
            )

        if role == "super_admin":

            cursor.execute(
                """
                SELECT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.status,
                    c.station_id
                FROM cases c
                ORDER BY c.case_id DESC
                """
            )

        elif role == "admin":

            cursor.execute(
                """
                SELECT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.status,
                    c.station_id
                FROM cases c
                ORDER BY c.case_id DESC
                """
            )

        else:

            cursor.execute(
                """
                SELECT DISTINCT
                    c.case_id,
                    c.case_number,
                    c.title,
                    c.status,
                    c.station_id
                FROM cases c
                INNER JOIN case_assignments ca
                    ON c.case_id = ca.case_id
                WHERE ca.user_id = %s
                  AND ca.can_write = 1
                ORDER BY c.case_id DESC
                """,
                (user_id,)
            )

        cases_list = cursor.fetchall()

        print(
            "UPLOAD USER:",
            user_id
        )

        print(
            "UPLOAD ROLE:",
            role
        )

        print(
            "UPLOAD STATION:",
            station_id
        )

        print(
            "AVAILABLE CASES:",
            cases_list
        )

        return render_template(
            "upload_document.html",
            cases=cases_list
        )

    except Exception as e:

        if connection:
            connection.rollback()

        print(
            "UPLOAD DOCUMENT ERROR:",
            e
        )

        flash(
            "Document operation failed: "
            + str(e)
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# DOCUMENT LIST
# ============================================================

@app.route("/documents")
@login_required
def documents():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        if role in [
            "super_admin",
            "admin"
        ]:

            cursor.execute(
                """
                SELECT
                    d.*,
                    c.case_number,
                    c.title AS case_title,
                    u.username AS uploader
                FROM documents d
                INNER JOIN cases c
                    ON d.case_id = c.case_id
                LEFT JOIN users u
                    ON d.uploaded_by = u.id
                ORDER BY d.document_id DESC
                """
            )

        else:

            cursor.execute(
                """
                SELECT DISTINCT
                    d.*,
                    c.case_number,
                    c.title AS case_title,
                    u.username AS uploader
                FROM documents d
                INNER JOIN cases c
                    ON d.case_id = c.case_id
                INNER JOIN document_permissions dp
                    ON d.document_id = dp.document_id
                LEFT JOIN users u
                    ON d.uploaded_by = u.id
                WHERE dp.user_id = %s
                  AND (
                        dp.can_read = 1
                        OR dp.can_write = 1
                  )
                ORDER BY d.document_id DESC
                """,
                (user_id,)
            )

        document_list = cursor.fetchall()

        return render_template(
            "documents.html",
            documents=document_list
        )

    except Exception as e:

        print(
            "DOCUMENT LIST ERROR:",
            e
        )

        flash(
            "Unable to load documents."
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# VIEW DOCUMENT
# ============================================================

@app.route(
    "/view-document/<int:document_id>"
)
@login_required
def view_document(document_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        print("======================================")
        print("VIEW DOCUMENT")
        print("DOCUMENT ID:", document_id)
        print("USER ID:", user_id)
        print("USER ROLE:", role)

        cursor.execute(
            """
            SELECT
                d.document_id,
                d.case_id,
                d.file_name,
                d.file_path,
                d.document_type,
                d.sha256_hash,
                d.uploaded_by,
                d.uploaded_at,
                c.case_number,
                c.title AS case_title
            FROM documents d
            INNER JOIN cases c
                ON d.case_id = c.case_id
            WHERE d.document_id = %s
            LIMIT 1
            """,
            (document_id,)
        )

        document = cursor.fetchone()

        if not document:

            flash(
                "Document not found."
            )

            return redirect(
                url_for("documents")
            )

        if role in [
            "super_admin",
            "admin"
        ]:

            print(
                "ADMIN ACCESS GRANTED:",
                role
            )

        else:

            cursor.execute(
                """
                SELECT
                    can_read,
                    can_write
                FROM document_permissions
                WHERE document_id = %s
                  AND user_id = %s
                LIMIT 1
                """,
                (
                    document_id,
                    user_id
                )
            )

            permission = cursor.fetchone()

            print(
                "DOCUMENT PERMISSION:",
                permission
            )

            if not permission:

                flash(
                    "You do not have permission "
                    "to view this document."
                )

                return redirect(
                    url_for("documents")
                )

            if (
                permission["can_read"] != 1
                and permission["can_write"] != 1
            ):

                flash(
                    "You do not have permission "
                    "to view this document."
                )

                return redirect(
                    url_for("documents")
                )

        upload_folder = app.config[
            "UPLOAD_FOLDER"
        ]

        file_path = document["file_path"]

        physical_path = os.path.join(
            upload_folder,
            file_path
        )

        print(
            "UPLOAD FOLDER:",
            upload_folder
        )

        print(
            "DATABASE FILE PATH:",
            file_path
        )

        print(
            "PHYSICAL FILE PATH:",
            physical_path
        )

        print(
            "FILE EXISTS:",
            os.path.exists(physical_path)
        )

        if not os.path.exists(
            physical_path
        ):

            flash(
                "Physical document file not found: "
                + str(file_path)
            )

            return redirect(
                url_for("documents")
            )

        write_audit_log(
            user_id,
            "VIEW_DOCUMENT",
            "DOCUMENT",
            document_id,
            f"Viewed document {document['file_name']}"
        )

        return send_file(
            physical_path,
            as_attachment=False,
            download_name=document["file_name"]
        )

    except Exception as e:

        if connection:

            try:
                connection.rollback()
            except:
                pass

        print(
            "VIEW DOCUMENT ERROR:",
            repr(e)
        )

        flash(
            "Unable to open document: "
            + str(e)
        )

        return redirect(
            url_for("documents")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# VERIFY DOCUMENTS PAGE
# ============================================================

@app.route("/verify-documents")
@login_required
def verify_documents():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        if role in [
            "super_admin",
            "admin"
        ]:

            cursor.execute(
                """
                SELECT
                    d.document_id,
                    d.file_name,
                    d.file_path,
                    d.document_type,
                    d.sha256_hash,
                    d.uploaded_at,
                    c.case_number,
                    c.title AS case_title
                FROM documents d
                INNER JOIN cases c
                    ON d.case_id = c.case_id
                ORDER BY d.document_id DESC
                """
            )

        else:

            cursor.execute(
                """
                SELECT DISTINCT
                    d.document_id,
                    d.file_name,
                    d.file_path,
                    d.document_type,
                    d.sha256_hash,
                    d.uploaded_at,
                    c.case_number,
                    c.title AS case_title
                FROM documents d
                INNER JOIN cases c
                    ON d.case_id = c.case_id
                INNER JOIN document_permissions dp
                    ON d.document_id = dp.document_id
                WHERE dp.user_id = %s
                  AND (
                        dp.can_read = 1
                        OR dp.can_write = 1
                  )
                ORDER BY d.document_id DESC
                """,
                (user_id,)
            )

        documents_list = cursor.fetchall()

        return render_template(
            "verify_documents.html",
            documents=documents_list
        )

    except Exception as e:

        print(
            "VERIFY PAGE ERROR:",
            repr(e)
        )

        flash(
            "Unable to load verification page: "
            + str(e)
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# VERIFY ONE DOCUMENT
# ============================================================

@app.route(
    "/verify-document/<int:document_id>"
)
@login_required
def verify_document(document_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        print("======================================")
        print("VERIFY DOCUMENT")
        print("DOCUMENT ID:", document_id)
        print("USER ID:", user_id)
        print("USER ROLE:", role)

        # ====================================================
        # GET DOCUMENT
        # ====================================================

        cursor.execute(
            """
            SELECT
                d.document_id,
                d.case_id,
                d.file_name,
                d.file_path,
                d.document_type,
                d.sha256_hash,
                d.uploaded_by,
                d.uploaded_at,
                c.case_number,
                c.title AS case_title
            FROM documents d
            INNER JOIN cases c
                ON d.case_id = c.case_id
            WHERE d.document_id = %s
            LIMIT 1
            """,
            (document_id,)
        )

        document = cursor.fetchone()

        if not document:

            flash(
                "Document not found."
            )

            return redirect(
                url_for("verify_documents")
            )

        # ====================================================
        # PERMISSION CHECK
        # ====================================================

        if role in [
            "super_admin",
            "admin"
        ]:

            print(
                "VERIFY ACCESS GRANTED:",
                role
            )

        else:

            cursor.execute(
                """
                SELECT
                    can_read,
                    can_write
                FROM document_permissions
                WHERE document_id = %s
                  AND user_id = %s
                LIMIT 1
                """,
                (
                    document_id,
                    user_id
                )
            )

            permission = cursor.fetchone()

            print(
                "VERIFY PERMISSION:",
                permission
            )

            if not permission:

                flash(
                    "You do not have permission "
                    "to verify this document."
                )

                return redirect(
                    url_for("verify_documents")
                )

            if (
                permission["can_read"] != 1
                and permission["can_write"] != 1
            ):

                flash(
                    "You do not have permission "
                    "to verify this document."
                )

                return redirect(
                    url_for("verify_documents")
                )

        # ====================================================
        # PHYSICAL FILE
        # ====================================================

        physical_path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            document["file_path"]
        )

        print(
            "PHYSICAL FILE:",
            physical_path
        )

        print(
            "FILE EXISTS:",
            os.path.exists(physical_path)
        )

        if not os.path.exists(
            physical_path
        ):

            result_message = (
                "ERROR: Physical document file "
                "is missing."
            )

            action = "VERIFY_FILE_MISSING"

            cursor.execute(
                """
                INSERT INTO audit_logs
                (
                    user_id,
                    action,
                    entity_type,
                    entity_id,
                    details
                )
                VALUES
                (
                    %s,
                    %s,
                    'DOCUMENT',
                    %s,
                    %s
                )
                """,
                (
                    user_id,
                    action,
                    document_id,
                    result_message
                )
            )

            connection.commit()

            return render_template_string(
                """
                <!DOCTYPE html>
                <html>
                <head>
                    <title>Verification Result - SecureDoc</title>
                    <style>
                        body {
                            margin: 0;
                            padding: 40px;
                            font-family: Arial, sans-serif;
                            background: #f4f6f8;
                        }

                        .container {
                            max-width: 800px;
                            margin: auto;
                        }

                        .card {
                            background: white;
                            padding: 30px;
                            border-radius: 10px;
                            box-shadow: 0 3px 12px rgba(0,0,0,0.10);
                        }

                        .error {
                            padding: 18px;
                            background: #f8d7da;
                            color: #842029;
                            border-radius: 6px;
                            margin-top: 20px;
                            font-weight: bold;
                        }

                        .back {
                            display: inline-block;
                            margin-top: 20px;
                            padding: 10px 18px;
                            background: navy;
                            color: white;
                            text-decoration: none;
                            border-radius: 5px;
                        }

                        .info {
                            line-height: 1.8;
                        }
                    </style>
                </head>

                <body>

                <div class="container">

                    <div class="card">

                        <h1>Document Integrity Verification</h1>

                        <div class="info">

                            <strong>Document:</strong>
                            {{ document.file_name }}

                            <br>

                            <strong>Case:</strong>
                            {{ document.case_number }}

                            <br>

                            <strong>Document Type:</strong>
                            {{ document.document_type }}

                        </div>

                        <div class="error">
                            {{ result_message }}
                        </div>

                        <a
                            class="back"
                            href="{{ url_for('verify_documents') }}"
                        >
                            ← Back to Documents
                        </a>

                    </div>

                </div>

                </body>
                </html>
                """,
                document=document,
                result_message=result_message
            )

        # ====================================================
        # CALCULATE CURRENT HASH
        # ====================================================

        current_hash = calculate_sha256(
            physical_path
        )

        stored_hash = (
            document["sha256_hash"]
            or ""
        ).lower().strip()

        current_hash = (
            current_hash
            or ""
        ).lower().strip()

        print(
            "STORED HASH:",
            stored_hash
        )

        print(
            "CURRENT HASH:",
            current_hash
        )

        # ====================================================
        # COMPARE HASHES
        # ====================================================

        if current_hash == stored_hash:

            result_message = (
                "Document is ORIGINAL "
                "and has NOT been modified."
            )

            result_type = "success"

            action = "VERIFY_SUCCESS"

        else:

            result_message = (
                "WARNING: Document has been MODIFIED."
            )

            result_type = "danger"

            action = "VERIFY_FAILED"

        # ====================================================
        # AUDIT LOG
        # ====================================================

        cursor.execute(
            """
            INSERT INTO audit_logs
            (
                user_id,
                action,
                entity_type,
                entity_id,
                details
            )
            VALUES
            (
                %s,
                %s,
                'DOCUMENT',
                %s,
                %s
            )
            """,
            (
                user_id,
                action,
                document_id,
                f"{result_message} "
                f"Stored hash: {stored_hash}. "
                f"Current hash: {current_hash}."
            )
        )

        connection.commit()

        print(
            "VERIFICATION RESULT:",
            result_message
        )

        # ====================================================
        # SHOW RESULT DIRECTLY
        # ====================================================

        return render_template_string(
            """
            <!DOCTYPE html>
            <html>

            <head>

                <meta charset="UTF-8">

                <title>
                    Verification Result - SecureDoc
                </title>

                <style>

                    body {
                        margin: 0;
                        padding: 40px;
                        font-family: Arial, sans-serif;
                        background: #f4f6f8;
                    }

                    .container {
                        max-width: 900px;
                        margin: auto;
                    }

                    .card {
                        background: white;
                        padding: 30px;
                        border-radius: 10px;
                        box-shadow: 0 3px 12px rgba(0,0,0,0.10);
                    }

                    h1 {
                        margin-top: 0;
                        color: navy;
                    }

                    .info {
                        line-height: 1.9;
                        margin-top: 20px;
                    }

                    .result {
                        margin-top: 25px;
                        padding: 20px;
                        border-radius: 8px;
                        font-size: 20px;
                        font-weight: bold;
                    }

                    .success {
                        background: #d1e7dd;
                        color: #0f5132;
                        border: 1px solid #badbcc;
                    }

                    .danger {
                        background: #f8d7da;
                        color: #842029;
                        border: 1px solid #f5c2c7;
                    }

                    .hash-title {
                        margin-top: 25px;
                        font-weight: bold;
                    }

                    .hash {
                        background: #f1f1f1;
                        padding: 12px;
                        border-radius: 5px;
                        word-break: break-all;
                        font-family: monospace;
                        font-size: 12px;
                        margin-top: 8px;
                    }

                    .buttons {
                        margin-top: 25px;
                    }

                    .button {
                        display: inline-block;
                        padding: 11px 18px;
                        margin-right: 10px;
                        text-decoration: none;
                        border-radius: 5px;
                        background: navy;
                        color: white;
                    }

                    .button:hover {
                        background: darkblue;
                    }

                    .back {
                        background: #555;
                    }

                </style>

            </head>

            <body>

            <div class="container">

                <div class="card">

                    <h1>
                        Document Integrity Verification
                    </h1>

                    <div class="info">

                        <strong>Document:</strong>
                        {{ document.file_name }}

                        <br>

                        <strong>Case Number:</strong>
                        {{ document.case_number }}

                        <br>

                        <strong>Case Title:</strong>
                        {{ document.case_title }}

                        <br>

                        <strong>Document Type:</strong>
                        {{ document.document_type }}

                        <br>

                        <strong>Uploaded At:</strong>
                        {{ document.uploaded_at }}

                    </div>

                    <div class="result {{ result_type }}">
                        {{ result_message }}
                    </div>

                    <div class="hash-title">
                        Stored SHA-256:
                    </div>

                    <div class="hash">
                        {{ stored_hash }}
                    </div>

                    <div class="hash-title">
                        Current SHA-256:
                    </div>

                    <div class="hash">
                        {{ current_hash }}
                    </div>

                    <div class="buttons">

                        <a
                            class="button"
                            href="{{ url_for('verify_documents') }}"
                        >
                            ← Back to Verification
                        </a>

                        <a
                            class="button back"
                            href="{{ url_for('dashboard') }}"
                        >
                            Dashboard
                        </a>

                    </div>

                </div>

            </div>

            </body>

            </html>
            """,
            document=document,
            result_message=result_message,
            result_type=result_type,
            stored_hash=stored_hash,
            current_hash=current_hash
        )

    except Exception as e:

        if connection:

            try:
                connection.rollback()
            except:
                pass

        print(
            "======================================"
        )

        print(
            "VERIFY DOCUMENT ERROR"
        )

        print(
            repr(e)
        )

        print(
            "======================================"
        )

        flash(
            "Verification failed: " + str(e)
        )

        return redirect(
            url_for("verify_documents")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# MANAGE USERS
# ============================================================

@app.route("/manage-users")
@login_required
@role_required("super_admin", "admin")
def manage_users():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        current_user = get_current_user()

        if current_user["role"] == "super_admin":

            cursor.execute(
                """
                SELECT
                    u.id,
                    u.username,
                    u.email,
                    u.role,
                    u.account_status,
                    u.station_id,
                    ps.station_name
                FROM users u
                LEFT JOIN police_stations ps
                    ON u.station_id = ps.station_id
                WHERE u.role != 'super_admin'
                ORDER BY u.id DESC
                """
            )

        else:

            cursor.execute(
                """
                SELECT
                    u.id,
                    u.username,
                    u.email,
                    u.role,
                    u.account_status,
                    u.station_id,
                    ps.station_name
                FROM users u
                LEFT JOIN police_stations ps
                    ON u.station_id = ps.station_id
                WHERE u.role != 'super_admin'
                  AND (
                        u.station_id = %s
                        OR u.station_id IS NULL
                  )
                ORDER BY u.id DESC
                """,
                (current_user["station_id"],)
            )

        users = cursor.fetchall()

        cursor.execute(
            """
            SELECT
                station_id,
                station_name,
                station_code,
                location
            FROM police_stations
            ORDER BY station_name
            """
        )

        stations_list = cursor.fetchall()

        return render_template(
            "manage_users.html",
            users=users,
            stations=stations_list
        )

    except Exception as e:

        print(
            "MANAGE USERS ERROR:",
            e
        )

        flash(
            "Unable to load users: " + str(e)
        )
        
        return (
    "MANAGE USERS ERROR: " + str(e),
    500
)
        

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

   
# ============================================================
# CHANGE ROLE
# ============================================================

@app.route(
    "/change-role/<int:user_id>",
    methods=["POST"]
)
@role_required(
    "super_admin",
    "admin"
)
def change_role(user_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        admin_id = session.get("user_id")
        current_role = session.get("role")

        new_role = request.form.get(
            "role",
            ""
        ).strip()

        allowed_roles = [
            "admin",
            "investigator",
            "forensic_officer",
            "auditor"
        ]

        if current_role == "super_admin":

            allowed_roles.append(
                "super_admin"
            )

        if new_role not in allowed_roles:

            flash(
                "Invalid role selected."
            )

            return redirect(
                url_for("manage_users")
            )

        cursor.execute(
            """
            SELECT
                username,
                role
            FROM users
            WHERE id = %s
            LIMIT 1
            """,
            (user_id,)
        )

        target = cursor.fetchone()

        if not target:

            flash(
                "User not found."
            )

            return redirect(
                url_for("manage_users")
            )

        if (
            current_role == "admin"
            and new_role == "super_admin"
        ):

            flash(
                "Admin cannot create a Super Admin."
            )

            return redirect(
                url_for("manage_users")
            )

        cursor.execute(
            """
            UPDATE users
            SET role = %s
            WHERE id = %s
            """,
            (
                new_role,
                user_id
            )
        )

        connection.commit()

        write_audit_log(
            admin_id,
            "CHANGE_ROLE",
            "USER",
            user_id,
            f"Changed {target['username']} "
            f"role from {target['role']} "
            f"to {new_role}"
        )

        flash(
            "User role updated successfully."
        )

    except Exception as e:

        if connection:
            connection.rollback()

        print(
            "CHANGE ROLE ERROR:",
            e
        )

        flash(
            "Unable to change user role."
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

    return redirect(
        url_for("manage_users")
    )

# ============================================================
# ASSIGN STATION
# ============================================================

@app.route(
    "/assign-station/<int:user_id>",
    methods=["POST"]
)
@login_required
@role_required(
    "super_admin",
    "admin"
)
def assign_station(user_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        admin_id = session.get("user_id")

        station_id = request.form.get(
            "station_id",
            ""
        ).strip()

        print(
            "ASSIGN STATION REQUEST:",
            "user_id =", user_id,
            "station_id =", station_id
        )

        if not station_id:

            flash(
                "Please select a station."
            )

            return redirect(
                url_for("manage_users")
            )

        # ----------------------------------------------------
        # CHECK THAT THE STATION EXISTS
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                station_id,
                station_name
            FROM police_stations
            WHERE station_id = %s
            """,
            (station_id,)
        )

        station = cursor.fetchone()

        if not station:

            flash(
                "Selected police station does not exist."
            )

            return redirect(
                url_for("manage_users")
            )

        # ----------------------------------------------------
        # CHECK THAT THE USER EXISTS
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT
                id,
                username
            FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        user = cursor.fetchone()

        if not user:

            flash(
                "User not found."
            )

            return redirect(
                url_for("manage_users")
            )

        # ----------------------------------------------------
        # ASSIGN STATION
        # ----------------------------------------------------

        cursor.execute(
            """
            UPDATE users
            SET station_id = %s
            WHERE id = %s
            """,
            (
                station_id,
                user_id
            )
        )

        # ----------------------------------------------------
        # VERIFY UPDATE
        # ----------------------------------------------------

        cursor.execute(
            """
            SELECT station_id
            FROM users
            WHERE id = %s
            """,
            (user_id,)
        )

        updated_user = cursor.fetchone()

        print(
            "UPDATED USER:",
            updated_user
        )

        if not updated_user:

            connection.rollback()

            flash(
                "Unable to verify user after station assignment."
            )

            return redirect(
                url_for("manage_users")
            )

        if str(updated_user["station_id"]) != str(station_id):

            connection.rollback()

            print(
                "STATION UPDATE FAILED:",
                "Expected =", station_id,
                "Actual =", updated_user["station_id"]
            )

            flash(
                "Station assignment could not be saved."
            )

            return redirect(
                url_for("manage_users")
            )

        # ----------------------------------------------------
        # COMMIT
        # ----------------------------------------------------

        connection.commit()

        # ----------------------------------------------------
        # AUDIT LOG
        # ----------------------------------------------------

        write_audit_log(
            admin_id,
            "ASSIGN_STATION",
            "USER",
            user_id,
            f"Assigned station "
            f"{station['station_name']} "
            f"(ID: {station_id}) "
            f"to user {user['username']}"
        )

        flash(
            f"{station['station_name']} "
            f"assigned successfully to "
            f"{user['username']}."
        )

    except Exception as e:

        if connection:

            connection.rollback()

        print(
            "ASSIGN STATION ERROR:",
            repr(e)
        )

        flash(
            "Unable to assign station: " + str(e)
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

    return redirect(
        url_for("manage_users")
    )

# ============================================================
# POLICE STATIONS
# ============================================================

@app.route("/stations")
@role_required(
    "super_admin",
    "admin"
)
def stations():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                station_id,
                station_name,
                station_code,
                location
            FROM police_stations
            ORDER BY station_id
            """
        )

        station_list = cursor.fetchall()

        return render_template(
            "stations.html",
            stations=station_list
        )

    except Exception as e:

        print(
            "STATIONS ERROR:",
            e
        )

        flash(
            "Unable to load stations."
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# ADD STATION
# ============================================================

@app.route(
    "/add-station",
    methods=["GET", "POST"]
)
@role_required("super_admin")
def add_station():

    if request.method == "POST":

        station_name = request.form.get(
            "station_name",
            ""
        ).strip()

        station_code = request.form.get(
            "station_code",
            ""
        ).strip()

        location = request.form.get(
            "location",
            ""
        ).strip()

        if not station_name:

            flash(
                "Station name is required."
            )

            return redirect(
                url_for("add_station")
            )

        connection = None
        cursor = None

        try:

            connection = get_db_connection()
            cursor = connection.cursor()

            cursor.execute(
                """
                INSERT INTO police_stations
                (
                    station_name,
                    station_code,
                    location
                )
                VALUES
                (
                    %s,
                    %s,
                    %s
                )
                """,
                (
                    station_name,
                    station_code,
                    location
                )
            )

            connection.commit()

            write_audit_log(
                session.get("user_id"),
                "CREATE",
                "STATION",
                cursor.lastrowid,
                f"Created station {station_name}"
            )

            flash(
                "Police station added successfully."
            )

            return redirect(
                url_for("stations")
            )

        except Exception as e:

            if connection:
                connection.rollback()

            print(
                "ADD STATION ERROR:",
                e
            )

            flash(
                "Unable to add station: " + str(e)
            )

        finally:

            if cursor:
                cursor.close()

            if connection:
                connection.close()

    return render_template(
        "add_station.html"
    )


# ============================================================
# MANAGE PERMISSIONS
# ============================================================

@app.route("/manage-permissions")
@role_required(
    "super_admin",
    "admin"
)
def manage_permissions():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            pymysql.cursors.DictCursor
        )

        cursor.execute(
            """
            SELECT
                dp.id,
                dp.document_id,
                dp.user_id,
                dp.can_read,
                dp.can_write,
                dp.granted_by,
                dp.granted_at,
                d.file_name,
                u.username
            FROM document_permissions dp

            INNER JOIN documents d
                ON dp.document_id = d.document_id

            INNER JOIN users u
                ON dp.user_id = u.id

            ORDER BY dp.id DESC
            """
        )

        permissions = cursor.fetchall()

        return render_template(
            "manage_permissions.html",
            permissions=permissions
        )

    except Exception as e:

        print(
            "MANAGE PERMISSIONS ERROR:",
            str(e)
        )

        return (
            "Manage Permissions Error: "
            + str(e),
            500
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# ============================================================
# DOCUMENT PERMISSIONS
# ============================================================

@app.route(
    "/document-permissions/<int:document_id>",
    methods=["GET", "POST"]
)
@role_required(
    "super_admin",
    "admin"
)
def document_permissions(document_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            pymysql.cursors.DictCursor
        )

        admin_id = session.get("user_id")


        # ====================================================
        # GET DOCUMENT
        # ====================================================

        cursor.execute(
            """
            SELECT
                d.document_id,
                d.file_name,
                d.document_type,
                d.case_id,
                c.case_number
            FROM documents d

            LEFT JOIN cases c
                ON d.case_id = c.case_id

            WHERE d.document_id = %s

            LIMIT 1
            """,
            (document_id,)
        )

        document = cursor.fetchone()


        if not document:

            flash(
                "Document not found."
            )

            return redirect(
                url_for("documents")
            )


        # ====================================================
        # SAVE PERMISSION
        # ====================================================

        if request.method == "POST":

            user_id = request.form.get(
                "user_id"
            )

            can_read = (
                1
                if request.form.get("can_read")
                else 0
            )

            can_write = (
                1
                if request.form.get("can_write")
                else 0
            )


            # Write permission requires Read permission

            if can_write:

                can_read = 1


            if not user_id:

                flash(
                    "Please select a user."
                )

                return redirect(
                    url_for(
                        "document_permissions",
                        document_id=document_id
                    )
                )


            # =================================================
            # CHECK EXISTING PERMISSION
            # =================================================

            cursor.execute(
                """
                SELECT
                    id
                FROM document_permissions

                WHERE document_id = %s
                  AND user_id = %s

                LIMIT 1
                """,
                (
                    document_id,
                    user_id
                )
            )

            existing = cursor.fetchone()


            # =================================================
            # UPDATE EXISTING PERMISSION
            # =================================================

            if existing:

                cursor.execute(
                    """
                    UPDATE document_permissions

                    SET
                        can_read = %s,
                        can_write = %s,
                        granted_by = %s

                    WHERE id = %s
                    """,
                    (
                        can_read,
                        can_write,
                        admin_id,
                        existing["id"]
                    )
                )


            # =================================================
            # CREATE NEW PERMISSION
            # =================================================

            else:

                cursor.execute(
                    """
                    INSERT INTO document_permissions
                    (
                        user_id,
                        document_id,
                        can_read,
                        can_write,
                        granted_by
                    )

                    VALUES
                    (
                        %s,
                        %s,
                        %s,
                        %s,
                        %s
                    )
                    """,
                    (
                        user_id,
                        document_id,
                        can_read,
                        can_write,
                        admin_id
                    )
                )


            connection.commit()


            # =================================================
            # AUDIT LOG
            # =================================================

            write_audit_log(
                admin_id,
                "DOCUMENT_PERMISSION",
                "DOCUMENT",
                document_id,
                f"Updated document permission "
                f"for user {user_id} "
                f"(Read={can_read}, Write={can_write})"
            )


            flash(
                "Document permission saved successfully."
            )


            return redirect(
                url_for(
                    "document_permissions",
                    document_id=document_id
                )
            )


        # ====================================================
        # GET APPROVED USERS
        # ====================================================

        cursor.execute(
            """
            SELECT
                id,
                username,
                role

            FROM users

            WHERE account_status = 'approved'

              AND role != 'super_admin'

            ORDER BY username
            """
        )

        users = cursor.fetchall()


        # ====================================================
        # GET EXISTING PERMISSIONS
        # ====================================================

        cursor.execute(
            """
            SELECT
                dp.id,
                dp.document_id,
                dp.user_id,
                dp.can_read,
                dp.can_write,
                dp.granted_by,
                dp.granted_at,
                u.username,
                u.role

            FROM document_permissions dp

            INNER JOIN users u
                ON dp.user_id = u.id

            WHERE dp.document_id = %s

            ORDER BY u.username
            """,
            (document_id,)
        )

        permissions = cursor.fetchall()


        # ====================================================
        # DISPLAY PAGE
        # ====================================================

        return render_template(
            "document_permissions.html",
            document=document,
            users=users,
            permissions=permissions
        )


    except Exception as e:

        if connection:

            connection.rollback()


        print(
            "DOCUMENT PERMISSIONS ERROR:",
            str(e)
        )


        return (
            "Document Permission Error: "
            + str(e),
            500
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# ============================================================
# AUDIT LOGS
# ============================================================

@app.route("/audit-logs")
@role_required(
    "super_admin",
    "admin",
    "auditor"
)
def audit_logs():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                a.*,
                u.username
            FROM audit_logs a
            LEFT JOIN users u
                ON a.user_id = u.id
            ORDER BY a.log_id DESC
            LIMIT 500
            """
        )

        logs = cursor.fetchall()

        return render_template(
            "audit_logs.html",
            logs=logs
        )

    except Exception as e:

        print(
            "AUDIT LOG ERROR:",
            e
        )

        flash(
            "Unable to load audit logs."
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# SEARCH
# ============================================================

@app.route("/search")
@login_required
def search():

    query = request.args.get(
        "q",
        ""
    ).strip()

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        user_id = session.get("user_id")
        role = session.get("role")

        cases_result = []
        documents_result = []

        if query:

            search_value = f"%{query}%"

            if role in [
                "super_admin",
                "admin"
            ]:

                cursor.execute(
                    """
                    SELECT
                        c.*,
                        ps.station_name
                    FROM cases c
                    LEFT JOIN police_stations ps
                        ON c.station_id = ps.station_id
                    WHERE
                        c.case_number LIKE %s
                        OR c.title LIKE %s
                        OR c.description LIKE %s
                    ORDER BY c.case_id DESC
                    """,
                    (
                        search_value,
                        search_value,
                        search_value
                    )
                )

            else:

                cursor.execute(
                    """
                    SELECT DISTINCT
                        c.*,
                        ps.station_name
                    FROM cases c
                    INNER JOIN case_assignments ca
                        ON c.case_id = ca.case_id
                    LEFT JOIN police_stations ps
                        ON c.station_id = ps.station_id
                    WHERE ca.user_id = %s
                      AND (
                            ca.can_read = 1
                            OR ca.can_write = 1
                      )
                      AND (
                            c.case_number LIKE %s
                            OR c.title LIKE %s
                            OR c.description LIKE %s
                      )
                    ORDER BY c.case_id DESC
                    """,
                    (
                        user_id,
                        search_value,
                        search_value,
                        search_value
                    )
                )

            cases_result = cursor.fetchall()

            if role in [
                "super_admin",
                "admin"
            ]:

                cursor.execute(
                    """
                    SELECT
                        d.*,
                        c.case_number,
                        c.title AS case_title
                    FROM documents d
                    INNER JOIN cases c
                        ON d.case_id = c.case_id
                    WHERE
                        d.file_name LIKE %s
                        OR d.document_type LIKE %s
                        OR c.case_number LIKE %s
                    ORDER BY d.document_id DESC
                    """,
                    (
                        search_value,
                        search_value,
                        search_value
                    )
                )

            else:

                cursor.execute(
                    """
                    SELECT DISTINCT
                        d.*,
                        c.case_number,
                        c.title AS case_title
                    FROM documents d
                    INNER JOIN cases c
                        ON d.case_id = c.case_id
                    INNER JOIN document_permissions dp
                        ON d.document_id = dp.document_id
                    WHERE dp.user_id = %s
                      AND (
                            dp.can_read = 1
                            OR dp.can_write = 1
                      )
                      AND (
                            d.file_name LIKE %s
                            OR d.document_type LIKE %s
                            OR c.case_number LIKE %s
                      )
                    ORDER BY d.document_id DESC
                    """,
                    (
                        user_id,
                        search_value,
                        search_value,
                        search_value
                    )
                )

            documents_result = cursor.fetchall()

        return render_template(
            "search.html",
            query=query,
            cases=cases_result,
            documents=documents_result
        )

    except Exception as e:

        print(
            "SEARCH ERROR:",
            e
        )

        flash(
            "Search failed."
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# SUPER ADMIN DASHBOARD
# ============================================================

@app.route("/super-admin")
@role_required("super_admin")
def super_admin_dashboard():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            """
        )

        total_users = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM cases
            """
        )

        total_cases = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM documents
            """
        )

        total_documents = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM police_stations
            """
        )

        total_stations = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM users
            WHERE account_status = 'pending'
            """
        )

        pending_users = cursor.fetchone()["total"]

        return render_template(
            "super_admin.html",
            total_users=total_users,
            total_cases=total_cases,
            total_documents=total_documents,
            total_stations=total_stations,
            pending_users=pending_users
        )

    except Exception as e:

        print(
            "SUPER ADMIN ERROR:",
            e
        )

        flash(
            "Unable to load Super Admin dashboard."
        )

        return redirect(
            url_for("dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# ============================================================
# CREATE ADMIN
# ============================================================

@app.route(
    "/create-admin",
    methods=["GET", "POST"]
)
@role_required("super_admin")
def create_admin():

    if request.method == "POST":

        username = request.form.get(
            "username",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip()

        password = request.form.get(
            "password",
            ""
        )

        station_id = request.form.get(
            "station_id"
        )

        if not username or not email or not password:

            flash(
                "All fields are required."
            )

            return redirect(
                url_for("create_admin")
            )

        connection = None
        cursor = None

        try:

            connection = get_db_connection()
            cursor = connection.cursor()

            cursor.execute(
                """
                SELECT id
                FROM users
                WHERE username = %s
                   OR email = %s
                LIMIT 1
                """,
                (
                    username,
                    email
                )
            )

            existing = cursor.fetchone()

            if existing:

                flash(
                    "Username or email already exists."
                )

                return redirect(
                    url_for("create_admin")
                )

            password_hash = generate_password_hash(
                password
            )

            cursor.execute(
                """
                INSERT INTO users
                (
                    username,
                    email,
                    password_hash,
                    role,
                    account_status,
                    station_id
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    'admin',
                    'approved',
                    %s
                )
                """,
                (
                    username,
                    email,
                    password_hash,
                    station_id
                )
            )

            new_admin_id = cursor.lastrowid

            connection.commit()

            write_audit_log(
                session.get("user_id"),
                "CREATE_ADMIN",
                "USER",
                new_admin_id,
                f"Created admin {username}"
            )

            flash(
                "Admin created successfully."
            )

            return redirect(
                url_for("manage_users")
            )

        except Exception as e:

            if connection:
                connection.rollback()

            print(
                "CREATE ADMIN ERROR:",
                e
            )

            flash(
                "Unable to create admin: " + str(e)
            )

        finally:

            if cursor:
                cursor.close()

            if connection:
                connection.close()

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                station_id,
                station_name
            FROM police_stations
            ORDER BY station_name
            """
        )

        station_list = cursor.fetchall()

    except Exception as e:

        print(
            "CREATE ADMIN STATION ERROR:",
            e
        )

        station_list = []

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

    return render_template(
        "create_admin.html",
        stations=station_list
    )


# ============================================================
# DELETE CASE
# ============================================================

@app.route(
    "/delete-case/<int:case_id>",
    methods=["POST", "GET"]
)
@role_required(
    "super_admin",
    "admin"
)
def delete_case(case_id):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor()

        admin_id = session.get("user_id")

        cursor.execute(
            """
            SELECT
                case_id,
                case_number,
                title
            FROM cases
            WHERE case_id = %s
            LIMIT 1
            """,
            (case_id,)
        )

        case = cursor.fetchone()

        if not case:

            flash(
                "Case not found."
            )

            return redirect(
                url_for("cases")
            )

        cursor.execute(
            """
            SELECT
                document_id,
                file_path
            FROM documents
            WHERE case_id = %s
            """,
            (case_id,)
        )

        documents_list = cursor.fetchall()

        for document in documents_list:

            physical_path = os.path.join(
                app.config["UPLOAD_FOLDER"],
                document["file_path"]
            )

            if os.path.exists(
                physical_path
            ):

                try:

                    os.remove(
                        physical_path
                    )

                except Exception as file_error:

                    print(
                        "FILE DELETE ERROR:",
                        file_error
                    )

        cursor.execute(
            """
            DELETE FROM document_permissions
            WHERE document_id IN
            (
                SELECT document_id
                FROM documents
                WHERE case_id = %s
            )
            """,
            (case_id,)
        )

        cursor.execute(
            """
            DELETE FROM documents
            WHERE case_id = %s
            """,
            (case_id,)
        )

        cursor.execute(
            """
            DELETE FROM case_assignments
            WHERE case_id = %s
            """,
            (case_id,)
        )

        cursor.execute(
            """
            INSERT INTO audit_logs
            (
                user_id,
                action,
                entity_type,
                entity_id,
                details
            )
            VALUES
            (
                %s,
                'DELETE',
                'CASE',
                %s,
                %s
            )
            """,
            (
                admin_id,
                case_id,
                f"Deleted case "
                f"{case['case_number']} - "
                f"{case['title']}"
            )
        )

        cursor.execute(
            """
            DELETE FROM cases
            WHERE case_id = %s
            """,
            (case_id,)
        )

        connection.commit()

        flash(
            "Case deleted successfully."
        )

    except Exception as e:

        if connection:
            connection.rollback()

        print(
            "DELETE CASE ERROR:",
            e
        )

        flash(
            "Unable to delete case: " + str(e)
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

    return redirect(
        url_for("cases")
    )


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def page_not_found(error):

    return (
        render_template(
            "404.html"
        ),
        404
    )


@app.errorhandler(403)
def forbidden(error):

    return (
        render_template(
            "403.html"
        ),
        403
    )


@app.errorhandler(413)
def file_too_large(error):

    flash(
        "The uploaded file is too large. "
        "Maximum size is 50 MB."
    )

    return redirect(
        url_for("upload_document")
    )


@app.errorhandler(500)
def internal_server_error(error):

    return (
        render_template(
            "500.html"
        ),
        500
    )


# ============================================================
# RUN APPLICATION
# ============================================================

if __name__ == "__main__":

    print("")
    print("==========================================")
    print("        SECUREDOC APPLICATION")
    print("==========================================")
    print("Starting Flask server...")
    print("URL: http://127.0.0.1:5000")
    print("==========================================")
    print("")

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )