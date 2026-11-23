from werkzeug.security import generate_password_hash
from db import get_db_connection

username = "admin"
email = "admin@securedoc.com"
password = "Admin@123"

password_hash = generate_password_hash(password)

connection = get_db_connection()
cursor = connection.cursor()

cursor.execute(
    """
    INSERT INTO users (username, email, password_hash, role)
    VALUES (%s, %s, %s, %s)
    """,
    (username, email, password_hash, "admin")
)

connection.commit()

cursor.close()
connection.close()

print("Admin user created successfully!")