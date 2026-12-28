import sqlite3

def get_user(username):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE username = ?"
    cur.execute(query, (username,))
    return cur.fetchall()
