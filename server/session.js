const session = require("express-session");

const MySQLStore = require("express-mysql-session")(session);

const sessionStore = new MySQLStore({

    host: process.env.DB_HOST,

    port: Number(process.env.DB_PORT || 3306),

    user: process.env.DB_USER,

    password: process.env.DB_PASSWORD,

    database: process.env.DB_NAME,

    createDatabaseTable: true,

    schema: {
        tableName: "user_sessions"
    }

});

module.exports = {
    session,
    sessionStore
};