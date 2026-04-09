package com.example.Securityex;

import java.io.IOException;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class JwtFilter extends OncePerRequestFilter {

    @Autowired
    private UserRepo userRepo;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String header = request.getHeader("Authorization");

        // Added length check to prevent StringIndexOutOfBounds crashes
        if (header != null && header.startsWith("Bearer ") && header.length() > 7) {

            String token = header.substring(7);
            
            // TRY-CATCH ADDED HERE to prevent filter crashes on bad tokens
            try {
                String username = JwtUtil.getUsername(token);

                if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                    AppUser user = userRepo.findByUsername(username).orElse(null);

                    if (user != null) {
                        List<GrantedAuthority> authorities =
                                List.of(new SimpleGrantedAuthority(user.getAuthorities()));

                        UsernamePasswordAuthenticationToken auth =
                                new UsernamePasswordAuthenticationToken(
                                        username,
                                        null,
                                        authorities
                                );

                        SecurityContextHolder.getContext().setAuthentication(auth);
                    }
                }
            } catch (Exception e) {
                // If the token is expired or malformed, we catch the error here.
                // The filter chain continues unharmed to your public endpoints!
                System.out.println("JWT Token is invalid or expired: " + e.getMessage());
            }
        }

        filterChain.doFilter(request, response);
    }
}