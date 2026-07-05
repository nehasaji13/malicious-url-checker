package projectsindsa;

import java.util.Scanner;

public class Sample {
    public static void main(String[] args) {
        String filePath = "src/projectsindsa/malicious_urls.txt";
        int expectedElements = 2000;// The estimated number of URLs expected to be stored in the Bloom filter.
        double falsePositiveRate = 0.01;

        try (Scanner sc = new Scanner(System.in)) {
            MaliciousURLChecker checker = new MaliciousURLChecker(filePath, expectedElements, falsePositiveRate);
            System.out.println("Malicious URL Checker");
            System.out.println("Enter 'exit' to terminate the program\n");

            while (true) {
                System.out.print("Enter URL to check: ");
                String input = sc.nextLine().trim();// takes input and removes unwanted spaces at the start and end of string

                if (input.equalsIgnoreCase("exit")) break;
                if (input.isEmpty()) continue;// if there is no input, asks for url

                try {
                    if (!URLValidator.isValidURL(input)) {
                        System.out.println("Invalid URL format. Please enter a valid URL (e.g., https://example.com)\n");
                        continue;
                    }

                    CheckResult result = checker.isMalicious(input);//method in maliciousURLChecker, checks and formats url

                    System.out.println("\n--- URL Check Result ---");
                    System.out.println("URL: " + result.url);
                    System.out.println("Risk Score: " + result.riskScore);
                    System.out.println("Result: " + result.message);
                    if (!result.reasons.isEmpty()) {//Prints the reason 
                        System.out.println("Reason:");
                        for (String r : result.reasons) System.out.println(" - " + r);
                    }
                    System.out.println();
                } catch (Exception e) {
                    System.out.println("Error while checking URL: " + e.getMessage());
                }
            }

            System.out.println("\nExiting ");
        } catch (Exception e) {
            System.out.println("Fatal error: " + e.getMessage());
        }
    }
}