package com.example.Securityex;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.net.Authenticator;
import java.util.List;





@RestController
@RequestMapping("/users")
public class UserController {

    private final UserRepo userRepo;
    @Lazy
    private final PasswordEncoder passwordEncoder;

    public UserController(UserRepo userRepo, PasswordEncoder passwordEncoder) {
        this.userRepo = userRepo;
        this.passwordEncoder = passwordEncoder;
    }

    @PostMapping("/create")
    public ResponseEntity<String> postMethodName(@RequestBody AppUser user) {
        
        // CHECK IF USER ALREADY EXISTS
        if (userRepo.findByUsername(user.getUsername()).isPresent()) {
            return ResponseEntity.status(HttpStatusCode.valueOf(400)).body("Error: Username already taken!");
        }
        
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        user.setAuthorities("ROLE_USER");
        userRepo.save(user);
        
        return ResponseEntity.status(HttpStatusCode.valueOf(201)).body("User created successfully!");
    }
    
    @GetMapping("/getAll")
    public List<AppUser> getMethodName() {
        List<AppUser> list=userRepo.findAll();
        return list;
    }
    
    @GetMapping("/getme")
    public AppUser getMethodName(Authentication authentication) {
        AppUser user = userRepo.findByUsername(authentication.getName()).orElse(null);
        return user;
    }
    
    @PostMapping("/admin/{username}")
    public String postMethodName(@PathVariable String username) {
        //TODO: process POST request
        AppUser user = userRepo.findByUsername(username).orElse(null);
        user.setAuthorities("ROLE_ADMIN");
        userRepo.save(user);
        return "Made Admin successfully";
    }

     @Autowired
private AuthenticationManager authenticationManager;

// Change the parameters to accept a JSON body
@PostMapping("/login")
public String login(@RequestBody AppUser loginRequest) {

    Authentication auth = authenticationManager.authenticate(
            new UsernamePasswordAuthenticationToken(
                loginRequest.getUsername(), 
                loginRequest.getPassword()
            )
    );

    if (auth.isAuthenticated()) {
        return JwtUtil.generate(loginRequest.getUsername());
    }

    return "Invalid";
}
    
}