package com.example.signer;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/sign")
public class SignController {

    private final XMLSignerService signerService;

    public SignController(XMLSignerService signerService) {
        this.signerService = signerService;
    }

    @PostMapping
    public ResponseEntity<String> sign(@RequestBody String unsignedXml) throws Exception {
        String signedXml = signerService.signXML(unsignedXml);
        return ResponseEntity.ok(signedXml);
    }
}