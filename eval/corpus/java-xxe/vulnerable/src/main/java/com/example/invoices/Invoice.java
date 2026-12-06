package com.example.invoices;

import java.math.BigDecimal;

public record Invoice(String number, BigDecimal total) {}
