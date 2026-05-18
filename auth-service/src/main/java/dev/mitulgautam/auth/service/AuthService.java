package dev.mitulgautam.auth.service;

import dev.mitulgautam.auth.dto.request.LoginRequest;
import dev.mitulgautam.auth.dto.request.RefreshTokenRequest;
import dev.mitulgautam.auth.dto.request.RegisterRequest;
import dev.mitulgautam.auth.dto.response.AuthResponse;
import org.springframework.stereotype.Service;

public interface AuthService {
    AuthResponse login(LoginRequest request);
    AuthResponse register(RegisterRequest request);
    AuthResponse refreshToken(RefreshTokenRequest request);
}
