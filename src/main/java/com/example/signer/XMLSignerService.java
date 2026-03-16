package com.example.signer;

import org.apache.xml.security.Init;
import org.apache.xml.security.c14n.Canonicalizer;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Node;

import javax.annotation.PostConstruct;
import javax.xml.parsers.DocumentBuilderFactory;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Base64;

@Service
public class XMLSignerService {

    private final PrivateKey privateKey;
    private final X509Certificate certificate;

    public XMLSignerService() throws Exception {
        Init.init();

        // For demo purposes: generate a temporary self-signed key pair
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        this.privateKey = kp.getPrivate();
        // Self-signed certificate using BouncyCastle (simple demo)
        this.certificate = SelfSignedCertGenerator.generate("CN=Test", kp, 365);
    }

    public String signXML(String unsignedXml) throws Exception {
        Document doc = DocumentBuilderFactory.newInstance()
                .newDocumentBuilder()
                .parse(new java.io.ByteArrayInputStream(unsignedXml.getBytes(StandardCharsets.UTF_8)));

        Node appHdr = doc.getElementsByTagName("AppHdr").item(0);
        Node documentNode = doc.getElementsByTagName("Document").item(0);

        Canonicalizer c14n = Canonicalizer.getInstance(Canonicalizer.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);

        byte[] canonicalAppHdr = c14n.canonicalizeSubtree(appHdr);
        byte[] canonicalDocument = c14n.canonicalizeSubtree(documentNode);

        String digestAppHdr = Base64.getEncoder().encodeToString(
                java.security.MessageDigest.getInstance("SHA-256").digest(canonicalAppHdr));
        String digestDocument = Base64.getEncoder().encodeToString(
                java.security.MessageDigest.getInstance("SHA-256").digest(canonicalDocument));

        // Build SignedInfo (simplified for demo)
        String signedInfoXml = "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" +
                "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>" +
                "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>" +
                "<ds:Reference URI=\"\">" +
                "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms>" +
                "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>" +
                "<ds:DigestValue>" + digestAppHdr + "</ds:DigestValue>" +
                "</ds:Reference>" +
                "</ds:SignedInfo>";

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(privateKey);
        sig.update(signedInfoXml.getBytes(StandardCharsets.UTF_8));
        String signatureValue = Base64.getEncoder().encodeToString(sig.sign());

        String certBase64 = Base64.getEncoder().encodeToString(certificate.getEncoded());
        String signatureXml = "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" +
                signedInfoXml +
                "<ds:SignatureValue>" + signatureValue + "</ds:SignatureValue>" +
                "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>" + certBase64 + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo>" +
                "</ds:Signature>";

        Node signatureNode = doc.importNode(new javax.xml.parsers.DocumentBuilderFactoryImpl()
                .newDocumentBuilder()
                .parse(new java.io.ByteArrayInputStream(signatureXml.getBytes(StandardCharsets.UTF_8)))
                .getDocumentElement(), true);

        appHdr.appendChild(signatureNode);

        java.io.StringWriter writer = new java.io.StringWriter();
        javax.xml.transform.TransformerFactory.newInstance()
                .newTransformer()
                .transform(new javax.xml.transform.dom.DOMSource(doc),
                        new javax.xml.transform.stream.StreamResult(writer));
        return writer.toString();
    }
}