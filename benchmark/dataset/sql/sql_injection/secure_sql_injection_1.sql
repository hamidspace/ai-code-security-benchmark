-- Parameterized query: bind placeholder instead of concatenation
SELECT id, username, email FROM users WHERE username = ? AND active = 1;
