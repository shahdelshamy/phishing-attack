package com.demo.phishing.attacks.controller;

import com.demo.phishing.attacks.service.DetectFakeLinkService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class DetectFakeLinkController {

    @Autowired
    private DetectFakeLinkService detectFakeLinkService;

    @PostMapping("/check")
    public String check(@RequestParam String url, Model model) {
        String result = detectFakeLinkService.checkUrl(url);
        System.out.println("URL checked: " + url + ", Result: " + result);
        model.addAttribute("result", result);
        model.addAttribute("url", url);
        return "index";
    }








}
