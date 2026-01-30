package com.security;

import java.security.Key;
import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;

/**
 * It is a helper class where we defined the logic for generating and validating
 * the tokens token will be send by the client in the header AUTHORIZATION
 * Bearer<Token>
 */
@Component
public class JwtUtils {
	private String jwtSecret = "dfyiuhdygiuw367628368ghausgqe376ghcd373766JHDHJDHKdueu36783j";
	private int jwtExpirationMs = 172800000;

	public String getJwtFromHeader(HttpServletRequest request) {
		String bearerToken = request.getHeader("Authorization");
		if (bearerToken != null && bearerToken.startsWith("Bearer "))
			return bearerToken.substring(7);
		return null;
	}

	public String generateJwtTokenFromUsername(UserDetails userDetails) {
		return Jwts.builder().subject(userDetails.getUsername())
				.claim("roles", userDetails.getAuthorities().stream().map(a -> a.getAuthority()).toList())
				.issuedAt(new Date()).expiration(new Date(new Date().getTime() + jwtExpirationMs)).signWith(key())
				.compact();
	}

	public Key key() {
		return Keys.hmacShaKeyFor(Decoders.BASE64.decode(jwtSecret));
	}

	public boolean validateToken(String jwtToken) {

		try {
			Jwts.parser().verifyWith((SecretKey) key()).build().parseSignedClaims(jwtToken);
		} catch (Exception e) {
			e.printStackTrace();
		}
		return true;
	}

	public String getUsernameFromToken(String jwtToken) {
		return Jwts.parser().verifyWith((SecretKey) key()).build().parseSignedClaims(jwtToken).getPayload()
				.getSubject();
	}

	public Claims getClaims(String jwtToken) {
		return Jwts.parser().verifyWith((SecretKey) key()).build().parseSignedClaims(jwtToken).getPayload();
	}

}
