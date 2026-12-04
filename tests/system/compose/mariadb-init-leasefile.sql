-- Q269 (R51) - the lease-file stack's one database: Jen's own. Kea has none here (its leases are in a file and its
-- reservations are in its configuration file), so no `kea` database, user or table exists.
CREATE DATABASE IF NOT EXISTS jen;
CREATE USER IF NOT EXISTS 'jen'@'%' IDENTIFIED BY 'jen_pw';
GRANT ALL PRIVILEGES ON jen.* TO 'jen'@'%';
FLUSH PRIVILEGES;
