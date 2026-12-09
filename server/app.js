require("dotenv").config();

const express = require("express");

const helmet = require("helmet");

const rateLimit = require("express-rate-limit");

const { session, sessionStore } =
    require("./config/session");

const authRoutes = require("./routes/authRoutes");

const {
    requireAuth,
    allowRoles
} = require("./middleware/authMiddleware");

const pool = require("./config/db");

const app = express();

if (process.env.NODE_ENV === "production") {
    app.set("trust proxy", 1);
}

app.use(helmet());

app.use(express.json());

app.use(express.urlencoded({
    extended: true
}));


app.use((req, res, next) => {

    const unsafeMethods = [
        "POST",
        "PUT",
        "PATCH",
        "DELETE"
    ];

    if (!unsafeMethods.includes(req.method)) {
        return next();
    }

    if (req.get("Origin") !== process.env.APP_ORIGIN) {

        return res.status(403).json({

            success: false,

            message: "Invalid request origin"

        });

    }

    next();

});


app.use(session({

    name: "asset.sid",

    secret: process.env.SESSION_SECRET,

    store: sessionStore,

    resave: false,

    saveUninitialized: false,

    cookie: {

        httpOnly: true,

        secure: process.env.NODE_ENV === "production",

        sameSite: "lax",

        maxAge: 1000 * 60 * 60 * 2

    }

}));


const loginLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 10,

    standardHeaders: "draft-8",

    legacyHeaders: false,

    message: {
        success: false,
        message: "Too many login attempts. Try again later."
    }

});

app.use(
    "/api/auth/login",
    loginLimiter
);

app.use("/api/auth", authRoutes);



app.get("/api/health", async (req, res) => {

    try {

        await pool.query("SELECT 1");

        res.status(200).json({

            status: "OK",

            database: "Connected"

        });

    } catch (error) {

        res.status(503).json({

            status: "ERROR",

            database: "Disconnected"

        });

    }

});



app.get(
    "/api/admin/dashboard",
    requireAuth,
    allowRoles("admin"),
    (req, res) => {

        res.json({

            message: "Welcome to the admin dashboard",

            user: req.session.user

        });

    }
);

app.get(
    "/api/admin/users",
    requireAuth,
    allowRoles("admin"),
    async (req, res, next) => {

        try {

            const [users] = await pool.execute(
                `SELECT id, full_name, email, role, created_at
                 FROM users`
            );

            res.json({
                success: true,
                users
            });

        } catch (error) {

            next(error);

        }

    }
);



app.get(
    "/api/assets",
    requireAuth,
    allowRoles("admin", "employee", "technician"),
    (req, res) => {

        res.json({

            message: "Authorized asset access",

            user: req.session.user

        });

    }
);

app.get(
    "/api/tickets",
    requireAuth,
    async (req, res, next) => {

        try {

            let query;
            let params = [];

            if (req.session.user.role === "admin") {

                query = `
                    SELECT *
                    FROM tickets
                    ORDER BY created_at DESC
                `;

            } else {

                query = `
                    SELECT *
                    FROM tickets
                    WHERE reported_by = ?
                    ORDER BY created_at DESC
                `;

                params = [req.session.user.id];

            }

            const [tickets] = await pool.execute(
                query,
                params
            );

            res.json({
                success: true,
                tickets
            });

        } catch (error) {

            next(error);

        }

    }
);



app.use((error, req, res, next) => {

    console.error(error);

    if (res.headersSent) {
        return next(error);
    }

    res.status(500).json({

        success: false,

        message: "Internal server error"

    });

});

module.exports = app;