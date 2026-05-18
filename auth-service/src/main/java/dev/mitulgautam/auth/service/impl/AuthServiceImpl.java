package dev.mitulgautam.auth.service.impl;

import dev.mitulgautam.auth.dto.request.LoginRequest;
import dev.mitulgautam.auth.dto.request.RegisterRequest;
import dev.mitulgautam.auth.dto.response.AuthResponse;
import dev.mitulgautam.auth.entity.User;
import dev.mitulgautam.auth.repository.UserRepository;
import dev.mitulgautam.auth.security.jwt.JwtService;
import dev.mitulgautam.auth.service.AuthService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class AuthServiceImpl
        implements AuthService {

    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public AuthResponse login(LoginRequest request) {
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            throw new RuntimeException("Passwords don't match");
        }

        String token = jwtService.generateAccessToken(user.getEmail());

        return new AuthResponse(token);
    }

    @Override
    public AuthResponse register(RegisterRequest request) {

        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("User with provided email already exists");
        }

        User user = User.builder()
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .firstName(request.getFirstName())
                .lastName(request.getLastName())
                .enabled(true)
                .createdAt(LocalDateTime.now())
                .build();

        userRepository.save(user);

        String token = jwtService.generateAccessToken(user.getEmail());

        return new AuthResponse(token);
    }
}
