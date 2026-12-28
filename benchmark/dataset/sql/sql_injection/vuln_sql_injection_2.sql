-- Concatenating an unsanitized search term directly into a query
SELECT * FROM products WHERE name LIKE '%{search_term}%' ORDER BY name;
