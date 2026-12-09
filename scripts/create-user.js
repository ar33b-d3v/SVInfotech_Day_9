const path  = require("path");
require("dotenv").config({
    path: path.resolve(__dirname, "../.env" )
});  
const bcrypt = require("bcryptjs");
const pool = require("../server/db.js");

async function createUser() {
    try{
        const name = process.env.USER_NAME
        const email = process.env.USER_EMAIL;
        const password = process.env.USER_PASSWORD;
        const role = process.env.USER_ROLE;
        
        const allowedRoles = ['employee', 'admin', 'technician'];

        const requiredVariables = [
            "USER_NAME",
            "USER_EMAIL",
            "USER_PASSWORD",
            "USER_ROLE"
        ];

        const missingVariables = requiredVariables.filter(
            variable => !process.env[variable]
        );

        if (missingVariables.length > 0) {
            throw new Error(
            `Missing environment variables: ${missingVariables.join(", ")}`
            );
        }

        if (!allowedRoles.includes(role)){
            throw new Error("Invalid user role");
        }

        if (password.length < 8){
            throw new Error("Password must contain atleast 8 characters");
        }

        const passwordHash = await bcrypt.hash(password, 8);

        await pool.execute(
            `insert into users 
            (full_name, email, password_hash, role)
            values(?, ?, ?, ?)
            on duplicate key update
            full_name = values(full_name),
            email = values(email),
            password_hash = values(password_hash),
            role = values(role)`,
            [name, email, passwordHash, role]
        );

        console.log("User created successfully!");

    }catch (error){
        console.error(error.message);
        process.exitCode = 1;
    }finally {
        await pool.end();
    }
   
    
}
createUser();
