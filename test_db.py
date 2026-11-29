import pymysql

print("1. Python started")

try:
    print("2. Connecting to MySQL...")

    connection = pymysql.connect(
        host="127.0.0.1",
        port=3306,
        user="root",
        password="tajsulthana0313@",
        database="securedoc",
        connect_timeout=5,
        cursorclass=pymysql.cursors.DictCursor
    )

    print("3. CONNECTED SUCCESSFULLY!")

    cursor = connection.cursor()

    cursor.execute("SELECT DATABASE() AS database_name;")
    result = cursor.fetchone()

    print("4. Database:", result["database_name"])

    cursor.close()
    connection.close()

except Exception as error:
    print("5. ERROR:")
    print(type(error).__name__)
    print(error)