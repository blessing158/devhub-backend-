
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { query } = require("./db");

const router = express.Router();

function createToken(user) {
    const secret = process.env.JWT_SECRET;

    if (!secret) {
        throw new Error("JWT_SECRET is not configured");
    }

    return jwt.sign(
        { sub: user.id },
        secret,
        {
            algorithm: "HS256",
            expiresIn: "7d"
        }
    );
}

// AUTHENTICATION MIDDLEWARE
function authenticateToken(req, res, next) {
    const header = req.headers.authorization || "";
    const parts = header.split(" ");

    if (parts.length !== 2 || parts[0] !== "Bearer") {
        return res.status(401).json({
            error: "Authentication token required"
        });
    }

    try {
        const secret = process.env.JWT_SECRET;

        if (!secret) {
            throw new Error("JWT_SECRET is not configured");
        }

        const decoded = jwt.verify(parts[1], secret, {
            algorithms: ["HS256"]
        });

        req.userId = decoded.sub;
        next();

    } catch (error) {
        return res.status(401).json({
            error: "Invalid or expired authentication token"
        });
    }
}

// REGISTER
router.post("/register", async (req, res) => {
    try {
        const username = String(req.body.username || "")
            .trim()
            .toLowerCase();

        const email = String(req.body.email || "")
            .trim()
            .toLowerCase();

        const displayName = String(req.body.display_name || "")
            .trim();

        const password = req.body.password;

        if (!/^[a-z0-9_]{3,30}$/.test(username)) {
            return res.status(400).json({
                error: "Username must be 3-30 characters and use letters, numbers or underscores"
            });
        }

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
            email.length > 255) {
            return res.status(400).json({
                error: "Enter a valid email address"
            });
        }

        if (!displayName || displayName.length > 80) {
            return res.status(400).json({
                error: "Display name is required and must be under 80 characters"
            });
        }

        if (typeof password !== "string" ||
            password.length < 8 ||
            password.length > 72) {
            return res.status(400).json({
                error: "Password must contain 8-72 characters"
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const result = await query(
            `INSERT INTO users
            (username, email, password_hash, display_name)
            VALUES ($1, $2, $3, $4)
            RETURNING id, username, email, display_name, bio,
            profile_picture, created_at`,
            [username, email, passwordHash, displayName]
        );

        const user = result.rows[0];

        await query(
            `INSERT INTO user_settings (user_id)
            VALUES ($1)`,
            [user.id]
        );

        const token = createToken(user);

        return res.status(201).json({
            message: "Account created successfully",
            token: token,
            user: user
        });

    } catch (error) {
        if (error.code === "23505") {
            return res.status(409).json({
                error: "Username or email is already registered"
            });
        }

        console.error("Registration error:", error.message);

        return res.status(500).json({
            error: "Could not create account"
        });
    }
});

// LOGIN
router.post("/login", async (req, res) => {
    try {
        const email = String(req.body.email || "")
            .trim()
            .toLowerCase();

        const password = req.body.password;

        if (!email || typeof password !== "string") {
            return res.status(400).json({
                error: "Email and password are required"
            });
        }

        const result = await query(
            `SELECT id, username, email, password_hash,
            display_name, bio, profile_picture
            FROM users
            WHERE email = $1`,
            [email]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                error: "Invalid email or password"
            });
        }

        const user = result.rows[0];

        const validPassword = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!validPassword) {
            return res.status(401).json({
                error: "Invalid email or password"
            });
        }

        delete user.password_hash;

        const token = createToken(user);

        return res.json({
            message: "Login successful",
            token: token,
            user: user
        });

    } catch (error) {
        console.error("Login error:", error.message);

        return res.status(500).json({
            error: "Could not log in"
        });
    }
});

// GET CURRENT USER
router.get("/me", authenticateToken, async (req, res) => {
    try {
        const result = await query(
            `SELECT id, username, email, display_name,
            bio, profile_picture, created_at
            FROM users
            WHERE id = $1`,
            [req.userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "User not found"
            });
        }

        return res.json({
            user: result.rows[0]
        });

    } catch (error) {
        console.error("Profile error:", error.message);

        return res.status(500).json({
            error: "Could not load profile"
        });
    }
});


// TEMPORARY ACCOUNT PASSWORD RECOVERY
const crypto = require("crypto");
const rateLimit = require("express-rate-limit");

const recoveryLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    standardHeaders: "draft-8",
    legacyHeaders: false
});

router.post("/recover-password", recoveryLimiter, async (req, res) => {
    try {
        const email = String(req.body.email || "")
            .trim()
            .toLowerCase();

        const newPassword = req.body.new_password;
        const suppliedSecret = req.get("x-account-recovery-secret") || "";
        const expectedSecret = process.env.ACCOUNT_RECOVERY_SECRET || "";

        if (!expectedSecret || !suppliedSecret) {
            return res.status(401).json({
                error: "Recovery authorization failed"
            });
        }

        const supplied = Buffer.from(suppliedSecret, "utf8");
        const expected = Buffer.from(expectedSecret, "utf8");

        if (supplied.length !== expected.length ||
            !crypto.timingSafeEqual(supplied, expected)) {
            return res.status(401).json({
                error: "Recovery authorization failed"
            });
        }

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
            email.length > 255) {
            return res.status(400).json({
                error: "Enter a valid email address"
            });
        }

        if (typeof newPassword !== "string" ||
            newPassword.length < 8 ||
            newPassword.length > 72) {
            return res.status(400).json({
                error: "New password must contain 8-72 characters"
            });
        }

        const passwordHash = await bcrypt.hash(newPassword, 12);

        const result = await query(
            `UPDATE users
             SET password_hash = $1
             WHERE email = $2
             RETURNING id, username, email`,
            [passwordHash, email]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "Account not found"
            });
        }

        return res.json({
            message: "Password updated successfully",
            user: result.rows[0]
        });

    } catch (error) {
        console.error("Password recovery error:", error.message);

        return res.status(500).json({
            error: "Could not reset password"
        });
    }
});
            

module.exports = {
    router,
    authenticateToken
};
      
