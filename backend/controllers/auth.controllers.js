import genToken from "../config/token.js"
import User from "../models/user.model.js"
import bcrypt from "bcryptjs"
export const signUp=async (req,res)=>{
    try {
        // 1. Destructure 'username' as expected from the updated frontend payload
        const {firstName,lastName,username,email,password}=req.body
        
        let existEmail=await User.findOne({email})
        if(existEmail){
         return res.status(400).json({message:"email already exist !"})
        }
        
        // 2. Query using the correct field name 'username'
        let existUsername=await User.findOne({username})
        if(existUsername){
         return res.status(400).json({message:"username already exist !"})
        }
        if(password.length<8){
         return res.status(400).json({message:"password must be at least 8 characters"})
        }
       
        let hassedPassword=await bcrypt.hash(password,10)
       
        // 3. Pass 'username' into your document creation method
        const user=await User.create({
         firstName,
         lastName,
         username, 
         email,
         password:hassedPassword
        })

        let token=await genToken(user._id)
        res.cookie("token",token,{
         httpOnly:true,
         maxAge:7*24*60*60*1000,
         sameSite:"strict",
         secure:process.env.NODE_ENVIRONMENT==="production"
        })
       return res.status(201).json(user)

    } catch (error) {
        console.log(error);
        return res.status(500).json({message:"signup error"})
    }
}

export const login=async (req,res)=>{
    try {
        const {email,password}=req.body
        let user=await User.findOne({email})
        if(!user){
         return res.status(400).json({message:"user does not exist !"})
        }

       const isMatch=await bcrypt.compare(password,user.password)
       if(!isMatch){
        return res.status(400).json({message:"incorrect password"})
       }
   
        let token=await genToken(user._id)
        res.cookie("token",token,{
         httpOnly:true,
         maxAge:7*24*60*60*1000,
         sameSite:"strict",
         secure:process.env.NODE_ENVIRONMENT==="production"
        })
       return res.status(200).json(user)
    } catch (error) {
        console.log(error);
        return res.status(500).json({message:"login error"})
    }
}

export const logOut=async (req,res)=>{
    try {
        res.clearCookie("token")
        return res.status(200).json({message:"log out successfully"})
    } catch (error) {
        console.log(error);
        return res.status(500).json({message:"logout error"})
    }
}