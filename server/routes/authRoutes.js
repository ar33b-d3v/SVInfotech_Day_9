const express = require("express");

const bcrypt = require("bcryptjs");

const pool = require("../config/db");

const router = express.Router();

const {
    requireAuth
} = require("../middleware/authMiddleware");



router.post("/login", async (req, res, next) => {

    try {

        const { email, password } = req.body;

        if (
            typeof email !== "string" ||
            typeof password !== "string" ||
            !email.trim() ||
            !password ||
            email.length > 150 ||
            password.length > 128
        ) {

            return res.status(400).json({

                success: false,

                message: "Valid email and password are required"

            });

        }

        const [users] = await pool.execute(

            `SELECT id, full_name, email, password_hash, role
             FROM users
             WHERE email = ?
             LIMIT 1`,

            [email.trim()]

        );

        if (users.length === 0) {

            return res.status(401).json({

                success: false,

                message: "Invalid email or password"

            });

        }

        const user = users[0];

        const passwordMatch = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!passwordMatch) {

            return res.status(401).json({

                success: false,

                message: "Invalid email or password"

            });

        }

        
        req.session.regenerate((error) => {

            if (error) {
                return next(error);
            }

            req.session.user = {

                id: user.id,

                name: user.full_name,

                email: user.email,

                role: user.role

            };

            req.session.save((error) => {

                if (error) {
                    return next(error);
                }

                return res.status(200).json({

                    success: true,

                    message: "Login successful",

                    user: req.session.user

                });

            });

        });

    } catch (error) {

        next(error);

    }

});


router.get("/me", requireAuth, (req, res) => {

    res.json({

        success: true,

        user: req.session.user

    });

});



router.post("/logout", requireAuth, (req, res, next) => {

    req.session.destroy((error) => {

        if (error) {
            return next(error);
        }

        res.clearCookie("asset.sid", {

            httpOnly: true,

            secure: process.env.NODE_ENV === "production",

            sameSite: "lax",

            path: "/"

        });

        res.status(200).json({

            success: true,

            message: "Logout successful"

        });

    });

});


module.exports = router;