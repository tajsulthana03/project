from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_file
)

from werkzeug.security import (
    check_password_hash,
        generate_password_hash
)

import pymysql

from db import get_db_connection

import os
import hashlib
import uuid

from werkzeug.utils import secure_filename


app = Flask(__name__)

app.secret_key = "securedoc-secret-key"


# =========================================================
# ROLE PROTECTION
# =========================================================

def role_required(*allowed_roles):

    def decorator(function):

        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                return redirect(url_for("login"))

            if session.get("role") not in allowed_roles:
                return "Access Denied: You do not have permission to access this page."

            return function(*args, **kwargs)

        wrapper.__name__ = function.__name__

        return wrapper

    return decorator


# =========================================================
# REGISTER
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT *
            FROM users
            WHERE username = %s OR email = %s
            """,
            (username, email)
        )

        existing_user = cursor.fetchone()

        if existing_user:

            cursor.close()
            connection.close()

            flash("Username or email already exists.")

            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        cursor.execute(
            """
            INSERT INTO users
            (username, email, password_hash, role, account_status)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                username,
                email,
                password_hash,
                "investigator",
                "pending"
            )
        )

        connection.commit()

        cursor.close()
        connection.close()

        flash(
            "Registration successful. Please wait for admin approval."
        )

        return redirect(url_for("login"))

    return render_template("register.html")


# =========================================================
# LOGIN
# =========================================================

@app.route("/", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        connection = get_db_connection()

        cursor = connection.cursor(
            pymysql.cursors.DictCursor
        )

        cursor.execute(
            """
            SELECT *
            FROM users
            WHERE username = %s
            """,
            (username,)
        )

        user = cursor.fetchone()

        cursor.close()
        connection.close()

        if user and check_password_hash(
            user["password_hash"],
            password
        ):

            if user["account_status"] != "approved":

                flash(
                    "Your account is waiting for admin approval."
                )

                return redirect(url_for("login"))

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            return redirect(url_for("dashboard"))

        flash("Invalid username or password")

    return render_template("login.html")


# =========================================================
# ADMIN USER MANAGEMENT
# =========================================================

@app.route("/manage-users")
@role_required("admin")
def manage_users():

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    cursor.execute(
        """
        SELECT
            id,
            username,
            email,
            role,
            account_status,
            created_at
        FROM users
        ORDER BY id DESC
        """
    )

    users = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "manage_users.html",
        users=users
    )


# =========================================================
# APPROVE USER
# =========================================================

@app.route("/approve-user/<int:user_id>")
@role_required("admin")
def approve_user(user_id):

    connection = get_db_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        UPDATE users
        SET account_status = 'approved'
        WHERE id = %s
        """,
        (user_id,)
    )

    connection.commit()

    cursor.close()
    connection.close()

    flash("User approved successfully.")

    return redirect(url_for("manage_users"))


# =========================================================
# CHANGE USER ROLE
# =========================================================

@app.route("/change-role/<int:user_id>", methods=["POST"])
@role_required("admin")
def change_role(user_id):

    new_role = request.form["role"]

    allowed_roles = [
        "admin",
        "investigator",
        "forensic_officer",
        "auditor"
    ]

    if new_role not in allowed_roles:

        flash("Invalid role selected.")

        return redirect(url_for("manage_users"))

    connection = get_db_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        UPDATE users
        SET role = %s
        WHERE id = %s
        """,
        (new_role, user_id)
    )

    connection.commit()

    cursor.close()
    connection.close()

    flash("User role updated successfully.")

    return redirect(url_for("manage_users"))


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
@role_required(
    "admin",
    "investigator",
    "forensic_officer",
    "auditor"
)
def dashboard():

    pending_users = 0

    if session["role"] == "admin":

        connection = get_db_connection()

        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM users
            WHERE account_status = 'pending'
            """
        )

        pending_users = cursor.fetchone()[0]

        cursor.close()
        connection.close()

    return render_template(
        "dashboard.html",
        username=session["username"],
        role=session["role"],
        pending_users=pending_users
    )


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# =========================================================
# CASE MANAGEMENT
# =========================================================

@app.route("/cases", methods=["GET", "POST"])
@role_required("admin", "investigator")
def cases():

    if request.method == "POST":

        case_number = request.form["case_number"]
        title = request.form["title"]
        description = request.form["description"]
        status = request.form["status"]

        connection = get_db_connection()

        cursor = connection.cursor()

        try:

            cursor.execute(
                """
                INSERT INTO cases
                (
                    case_number,
                    title,
                    description,
                    status,
                    created_by
                )
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    case_number,
                    title,
                    description,
                    status,
                    session["user_id"]
                )
            )

            case_id = cursor.lastrowid

            connection.commit()

            # -------------------------------------------------
            # AUDIT LOG FOR CASE CREATION
            # -------------------------------------------------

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
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    session["user_id"],
                    "CREATE",
                    "CASE",
                    case_id,
                    f"Created case: {case_number} - {title}"
                )
            )

            connection.commit()

            flash("Case created successfully!")

        except Exception as e:

            connection.rollback()

            flash(
                f"Could not create case: {str(e)}"
            )

        finally:

            cursor.close()
            connection.close()

        return redirect(url_for("cases"))

    return render_template("cases.html")


# =========================================================
# VIEW SAVED CASES
# =========================================================

@app.route("/view-cases")
@role_required(
    "admin",
    "investigator",
    "forensic_officer",
    "auditor"
)
def view_cases():

    search = request.args.get(
        "search",
        ""
    ).strip()

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    if search:

        cursor.execute(
            """
            SELECT *
            FROM cases
            WHERE case_number LIKE %s
               OR title LIKE %s
            ORDER BY created_at DESC
            """,
            (
                f"%{search}%",
                f"%{search}%"
            )
        )

    else:

        cursor.execute(
            """
            SELECT *
            FROM cases
            ORDER BY case_id ASC
            """
        )

    cases = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "view_cases.html",
        cases=cases
    )


# =========================================================
# CASE DETAILS
# =========================================================

@app.route("/case-details/<int:case_id>")
@role_required(
    "admin",
    "investigator",
    "forensic_officer",
    "auditor"
)
def case_details(case_id):

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    cursor.execute(
        """
        SELECT *
        FROM cases
        WHERE case_id = %s
        """,
        (case_id,)
    )

    case = cursor.fetchone()

    if not case:

        cursor.close()
        connection.close()

        return "Case not found"

    cursor.execute(
        """
        SELECT *
        FROM documents
        WHERE case_id = %s
        ORDER BY document_id DESC
        """,
        (case_id,)
    )

    documents = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "case_details.html",
        case=case,
        documents=documents
    )


# =========================================================
# DOCUMENT UPLOAD
# =========================================================

@app.route("/upload-document", methods=["GET", "POST"])
@role_required(
    "admin",
    "investigator",
    "forensic_officer"
)
def upload_document():

    if request.method == "POST":

        case_id = request.form["case_id"]
        document_type = request.form["document_type"]
        document = request.files["document"]

        if document.filename == "":

            flash("Please select a document.")

            return redirect(
                url_for("upload_document")
            )

        # -------------------------------------------------
        # ORIGINAL FILE NAME
        # -------------------------------------------------

        original_filename = secure_filename(
            document.filename
        )

        # -------------------------------------------------
        # CREATE UPLOAD FOLDER
        # -------------------------------------------------

        upload_folder = os.path.join(
            app.root_path,
            "uploads"
        )

        os.makedirs(
            upload_folder,
            exist_ok=True
        )

        # -------------------------------------------------
        # CREATE UNIQUE PHYSICAL FILE NAME
        # -------------------------------------------------

        unique_filename = (
            uuid.uuid4().hex
            + "_"
            + original_filename
        )

        file_path = os.path.join(
            upload_folder,
            unique_filename
        )

        # -------------------------------------------------
        # SAVE TEMPORARILY
        # -------------------------------------------------

        document.save(file_path)

        # -------------------------------------------------
        # CALCULATE SHA-256
        # -------------------------------------------------

        sha256_hash = hashlib.sha256()

        with open(
            file_path,
            "rb"
        ) as file:

            for chunk in iter(
                lambda: file.read(4096),
                b""
            ):

                sha256_hash.update(chunk)

        document_hash = sha256_hash.hexdigest()

        # -------------------------------------------------
        # CHECK FOR DUPLICATE HASH
        # -------------------------------------------------

        connection = get_db_connection()

        cursor = connection.cursor(
            pymysql.cursors.DictCursor
        )

        cursor.execute(
            """
            SELECT
                documents.document_id,
                documents.file_name,
                documents.document_type,
                documents.sha256_hash,
                cases.case_number,
                cases.title
            FROM documents
            JOIN cases
                ON documents.case_id = cases.case_id
            WHERE documents.sha256_hash = %s
            LIMIT 1
            """,
            (document_hash,)
        )

        existing_document = cursor.fetchone()

        # -------------------------------------------------
        # DUPLICATE FOUND
        # -------------------------------------------------

        if existing_document:

            if os.path.exists(file_path):

                os.remove(file_path)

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
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    session["user_id"],
                    "DUPLICATE_DETECTED",
                    "DOCUMENT",
                    existing_document["document_id"],
                    (
                        f"Duplicate document attempted: "
                        f"{original_filename}. "
                        f"Existing document: "
                        f"{existing_document['file_name']} "
                        f"in case "
                        f"{existing_document['case_number']}"
                    )
                )
            )

            connection.commit()

            cursor.close()
            connection.close()

            flash(
                "Duplicate Document Detected! "
                f"This file already exists as "
                f"'{existing_document['file_name']}' "
                f"under case "
                f"{existing_document['case_number']}."
            )

            return redirect(
                url_for("upload_document")
            )

        # -------------------------------------------------
        # NEW DOCUMENT
        # -------------------------------------------------

        try:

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
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    case_id,
                    original_filename,
                    file_path,
                    document_type,
                    document_hash,
                    session["user_id"]
                )
            )

            document_id = cursor.lastrowid

            connection.commit()

            # -------------------------------------------------
            # AUDIT LOG FOR UPLOAD
            # -------------------------------------------------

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
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    session["user_id"],
                    "UPLOAD",
                    "DOCUMENT",
                    document_id,
                    (
                        f"Uploaded document: "
                        f"{original_filename}"
                    )
                )
            )

            connection.commit()

            flash(
                "Document uploaded successfully!"
            )

        except Exception as e:

            connection.rollback()

            if os.path.exists(file_path):

                os.remove(file_path)

            flash(
                f"Could not upload document: {str(e)}"
            )

        finally:

            cursor.close()
            connection.close()

        return redirect(
            url_for("upload_document")
        )

    # -----------------------------------------------------
    # GET CASES FOR DROPDOWN
    # -----------------------------------------------------

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    cursor.execute(
        """
        SELECT
            case_id,
            case_number,
            title
        FROM cases
        ORDER BY case_id DESC
        """
    )

    cases = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "upload_document.html",
        cases=cases
    )


# =========================================================
# VIEW DOCUMENTS
# =========================================================

@app.route("/documents")
@role_required(
    "admin",
    "investigator",
    "forensic_officer"
)
def documents():

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    cursor.execute(
        """
        SELECT
            documents.*,
            cases.case_number
        FROM documents
        JOIN cases
            ON documents.case_id = cases.case_id
        ORDER BY documents.document_id ASC
        """
    )

    documents = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "documents.html",
        documents=documents
    )


# =========================================================
# VIEW SINGLE DOCUMENT
# =========================================================

@app.route("/view-document/<int:document_id>")
@role_required(
    "admin",
    "investigator",
    "forensic_officer",
    "auditor"
)
def view_document(document_id):

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    cursor.execute(
        """
        SELECT *
        FROM documents
        WHERE document_id = %s
        """,
        (document_id,)
    )

    document = cursor.fetchone()

    cursor.close()
    connection.close()

    if not document:

        return "Document not found"

    file_path = document["file_path"]

    if not os.path.exists(file_path):

        return "Uploaded file not found on the server"

    return send_file(
        file_path,
        as_attachment=False,
        download_name=document["file_name"]
    )


# =========================================================
# VERIFY DOCUMENT INTEGRITY
# =========================================================

@app.route("/verify-document/<int:document_id>")
@role_required(
    "admin",
    "investigator",
    "forensic_officer"
)
def verify_document(document_id):

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    cursor.execute(
        """
        SELECT *
        FROM documents
        WHERE document_id = %s
        """,
        (document_id,)
    )

    document = cursor.fetchone()

    if not document:

        cursor.close()
        connection.close()

        return "Document not found"

    file_path = document["file_path"]

    # -----------------------------------------------------
    # CHECK WHETHER FILE STILL EXISTS
    # -----------------------------------------------------

    if not os.path.exists(file_path):

        cursor.close()
        connection.close()

        return """
        <h1>Document Integrity Verification</h1>

        <h2>WARNING: Document file is missing.</h2>

        <p>The stored file could not be found.</p>

        <br>

        <a href="/documents">
            Back to Documents
        </a>
        """

    # -----------------------------------------------------
    # CALCULATE CURRENT SHA-256
    # -----------------------------------------------------

    sha256_hash = hashlib.sha256()

    with open(
        file_path,
        "rb"
    ) as file:

        for chunk in iter(
            lambda: file.read(4096),
            b""
        ):

            sha256_hash.update(chunk)

    current_hash = sha256_hash.hexdigest()

    # -----------------------------------------------------
    # COMPARE HASHES
    # -----------------------------------------------------

    if current_hash == document["sha256_hash"]:

        result = (
            "Document is ORIGINAL and NOT MODIFIED."
        )

        action = "VERIFY_SUCCESS"

    else:

        result = (
            "WARNING: Document has been MODIFIED."
        )

        action = "VERIFY_FAILED"

    # -----------------------------------------------------
    # AUDIT VERIFICATION
    # -----------------------------------------------------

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
        VALUES (%s, %s, %s, %s, %s)
        """,
        (
            session["user_id"],
            action,
            "DOCUMENT",
            document_id,
            (
                f"Integrity verification: "
                f"{document['file_name']}"
            )
        )
    )

    connection.commit()

    cursor.close()
    connection.close()

    return f"""
    <h1>Document Integrity Verification</h1>

    <p>
        <strong>File:</strong>
        {document["file_name"]}
    </p>

    <p>
        <strong>Stored SHA-256:</strong><br>
        {document["sha256_hash"]}
    </p>

    <p>
        <strong>Current SHA-256:</strong><br>
        {current_hash}
    </p>

    <h2>{result}</h2>

    <br>

    <a href="/documents">
        Back to Documents
    </a>
    """


# =========================================================
# AUDIT LOGS
# =========================================================

@app.route("/audit-logs")
@role_required("admin", "auditor")
def audit_logs():

    connection = get_db_connection()

    cursor = connection.cursor(
        pymysql.cursors.DictCursor
    )

    cursor.execute(
        """
        SELECT
            audit_logs.log_id,
            audit_logs.user_id,
            users.username,
            audit_logs.action,
            audit_logs.entity_type,
            audit_logs.entity_id,
            audit_logs.details,
            audit_logs.created_at
        FROM audit_logs
        LEFT JOIN users
            ON audit_logs.user_id = users.id
        ORDER BY audit_logs.created_at DESC
        """
    )

    logs = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "audit_logs.html",
        logs=logs
    )


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )