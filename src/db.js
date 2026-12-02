
const { Pool } = require("pg");

const databaseUrl = process.env.DATABASE_URL;

const pool = databaseUrl
    ? new Pool({
        connectionString: databaseUrl,
        ssl: {
            rejectUnauthorized: false
        },
        max: 5,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 10000
    })
    : null;

async function query(text, params) {
    if (!pool) {
        throw new Error("DATABASE_URL is not configured");
    }

    return pool.query(text, params);
}

async function checkDatabase() {
    if (!pool) {
        return false;
    }

    await pool.query("SELECT 1");
    return true;
}

module.exports = {
    pool,
    query,
    checkDatabase
};
