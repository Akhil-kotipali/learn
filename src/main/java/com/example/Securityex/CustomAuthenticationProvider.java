package com.example.Securityex;

import java.util.ArrayList;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
@Component
public class CustomAuthenticationProvider implements AuthenticationProvider {

    @Autowired
    private UserRepo userRepo;


    @Autowired
    @Lazy
    private PasswordEncoder passwordEncoder;

    @Override
public Authentication authenticate(Authentication authentication) {

    String username = authentication.getName();
    String password = authentication.getCredentials().toString();

    // Use UsernameNotFoundException instead of RuntimeException
    AppUser user = userRepo.findByUsername(username)
            .orElseThrow(() -> new UsernameNotFoundException("User not found"));

    // Use BadCredentialsException instead of RuntimeException
    if (!passwordEncoder.matches(password, user.getPassword())) {
        throw new BadCredentialsException("Invalid password");
    }

    List<GrantedAuthority> authorities =
            List.of(new SimpleGrantedAuthority(user.getAuthorities()));

    return new UsernamePasswordAuthenticationToken(
            username,
            password,
            authorities
    );
}

    @Override
    public boolean supports(Class<?> authentication) {
        return authentication.equals(UsernamePasswordAuthenticationToken.class);
    }
}