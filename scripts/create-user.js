require("dotenv").config();
const bcrypt = require("bcryptjs");
const pool = require("../E:/Svinfo_projects/SVInfotech_Day_8/server/db.js");

async function createUser() {
    try{
        const name = process.env.USER_NAME
        const email = process.env.USER_EMAIL;
        const password = process.env.USER_PASSWORD;
        const role = process.env.USER_ROLE;
        
        const allowedRoles = ['employee', 'admin', 'technician'];

        if (!name || !email || !password || !role){
            throw new Error("Missing required user details");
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
