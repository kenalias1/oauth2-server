package com.example.oauth_server.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class HomeController {

    @GetMapping("/")
    public String home() {
        return "home"; // This must match "home.html"
    }

    @GetMapping("/welcome")
    public String welcome() {
        return "welcome"; // This must match "welcome.html"
    }
}
