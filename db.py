import pymysql


def get_db_connection():
    connection = pymysql.connect(
        host="127.0.0.1",
        port=3306,
        user="root",
        password="tajsulthana0313@",
        database="securedoc",
        connect_timeout=5,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False
    )

    return connection