from werkzeug.security import generate_password_hash
from db import get_db_connection


# =========================================================
# SUPER ADMIN DETAILS
# =========================================================

username = "superadmin"
email = "superadmin@securedoc.com"
password = "SuperAdmin@123"


# =========================================================
# CONNECT TO DATABASE
# =========================================================

connection = get_db_connection()
cursor = connection.cursor()


try:

    # =====================================================
    # CHECK IF SUPER ADMIN ALREADY EXISTS
    # =====================================================

    cursor.execute(
        """
        SELECT id
        FROM users
        WHERE username = %s
        """,
        (username,)
    )

    existing_user = cursor.fetchone()


    # =====================================================
    # IF USER ALREADY EXISTS
    # =====================================================

    if existing_user:

        print("Super Admin username already exists.")


    # =====================================================
    # CREATE SUPER ADMIN
    # =====================================================

    else:

        # Hash the password
        password_hash = generate_password_hash(password)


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
                'super_admin',
                'approved',
                NULL
            )
            """,
            (
                username,
                email,
                password_hash
            )
        )


        # Save changes
        connection.commit()


        # =================================================
        # SUCCESS MESSAGE
        # =================================================

        print()
        print("========================================")
        print("Super Admin created successfully!")
        print("========================================")
        print("Username :", username)
        print("Email    :", email)
        print("Password :", password)
        print("Role     : super_admin")
        print("Status   : approved")
        print("Station  : None")
        print("========================================")


finally:

    # Close database connection
    cursor.close()
    connection.close()