package dev.mitulgautam.auth.service;

import dev.mitulgautam.auth.dto.request.LoginRequest;
import dev.mitulgautam.auth.dto.request.RefreshTokenRequest;
import dev.mitulgautam.auth.dto.request.RegisterRequest;
import dev.mitulgautam.auth.dto.response.AuthResponse;
import dev.mitulgautam.auth.entity.RefreshToken;
import dev.mitulgautam.auth.entity.User;
import dev.mitulgautam.auth.repository.RefreshTokenRepository;
import dev.mitulgautam.auth.repository.UserRepository;
import dev.mitulgautam.auth.security.jwt.JwtService;
import dev.mitulgautam.auth.service.impl.AuthServiceImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(org.mockito.junit.jupiter.MockitoExtension.class)
class AuthServiceImplTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @InjectMocks
    private AuthServiceImpl authService;

    private RegisterRequest registerRequest;
    private LoginRequest loginRequest;
    private User user;

    @BeforeEach
    void setup() {
        registerRequest = new RegisterRequest();
        registerRequest.setEmail("test@teamflow.com");
        registerRequest.setPassword("password123");
        registerRequest.setFirstName("Test");
        registerRequest.setLastName("User");

        loginRequest = new LoginRequest();
        loginRequest.setEmail("test@teamflow.com");
        loginRequest.setPassword("password123");

        user = User.builder()
                .id(UUID.randomUUID())
                .email("test@teamflow.com")
                .password("encodedPassword")
                .enabled(true)
                .createdAt(LocalDateTime.now())
                .build();
    }

    @Test
    void shouldRegisterUserSuccessfully() {

        when(userRepository.existsByEmail(registerRequest.getEmail()))
                .thenReturn(false);

        when(passwordEncoder.encode(registerRequest.getPassword()))
                .thenReturn("encodedPassword");

        when(jwtService.generateAccessToken(anyString()))
                .thenReturn("access-token");

        when(jwtService.generateRefreshToken(anyString()))
                .thenReturn("refresh-token");

        AuthResponse response =
                authService.register(registerRequest);

        assertNotNull(response);
        assertEquals("access-token", response.getAccessToken());
        assertEquals("refresh-token", response.getRefreshToken());

        verify(userRepository).save(any(User.class));
        verify(refreshTokenRepository).save(any(RefreshToken.class));
    }

    @Test
    void shouldThrowWhenEmailAlreadyExists() {

        when(userRepository.existsByEmail(registerRequest.getEmail()))
                .thenReturn(true);

        RuntimeException ex = assertThrows(
                RuntimeException.class,
                () -> authService.register(registerRequest)
        );

        assertEquals("User with provided email already exists", ex.getMessage());
    }

    @Test
    void shouldLoginSuccessfully() {

        when(userRepository.findByEmail(loginRequest.getEmail()))
                .thenReturn(Optional.of(user));

        when(passwordEncoder.matches(
                loginRequest.getPassword(),
                user.getPassword()
        )).thenReturn(true);

        when(jwtService.generateAccessToken(anyString()))
                .thenReturn("access-token");

        when(jwtService.generateRefreshToken(anyString()))
                .thenReturn("refresh-token");

        AuthResponse response =
                authService.login(loginRequest);

        assertEquals("access-token", response.getAccessToken());
        assertEquals("refresh-token", response.getRefreshToken());
    }

    @Test
    void shouldThrowForInvalidPassword() {

        when(userRepository.findByEmail(loginRequest.getEmail()))
                .thenReturn(Optional.of(user));

        when(passwordEncoder.matches(anyString(), anyString()))
                .thenReturn(false);

        RuntimeException ex = assertThrows(
                RuntimeException.class,
                () -> authService.login(loginRequest)
        );

        assertEquals("Passwords don't match", ex.getMessage());
    }

    @Test
    void shouldRefreshTokenSuccessfully() {

        RefreshToken refreshToken = RefreshToken.builder()
                .token("old-refresh")
                .user(user)
                .revoked(false)
                .build();

        RefreshTokenRequest request =
                new RefreshTokenRequest();

        request.setRefreshToken("old-refresh");

        when(refreshTokenRepository.findByToken("old-refresh"))
                .thenReturn(Optional.of(refreshToken));

        when(jwtService.isTokenValid("old-refresh"))
                .thenReturn(true);

        when(jwtService.generateAccessToken(anyString()))
                .thenReturn("new-access");

        when(jwtService.generateRefreshToken(anyString()))
                .thenReturn("new-refresh");

        AuthResponse response =
                authService.refreshToken(request);

        assertEquals("new-access", response.getAccessToken());
        assertEquals("new-refresh", response.getRefreshToken());

        verify(refreshTokenRepository, times(2))
                .save(any(RefreshToken.class));
    }

    @Test
    void shouldThrowWhenRefreshTokenRevoked() {

        RefreshToken refreshToken = RefreshToken.builder()
                .token("revoked-token")
                .user(user)
                .revoked(true)
                .build();

        RefreshTokenRequest request = new RefreshTokenRequest();
        request.setRefreshToken("revoked-token");

        when(refreshTokenRepository.findByToken("revoked-token"))
                .thenReturn(Optional.of(refreshToken));

        RuntimeException ex = assertThrows(
                RuntimeException.class,
                () -> authService.refreshToken(request)
        );

        assertEquals("Refresh token revoked", ex.getMessage());
    }
}