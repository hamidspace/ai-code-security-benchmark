-- Example of a dynamic query built from user input in SQL
SELECT id, username, email FROM users WHERE username = '{username}' AND active = 1;
