/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef SL_IOSTREAM_USART_VCOM_CONFIG_H
#define SL_IOSTREAM_USART_VCOM_CONFIG_H

/* Nabu Casa Home Assistant Connect ZBT-1 / SkyConnect (EFR32MG21A020F512IM32)
 * CP2102N USB-UART bridge on USART0: 115200 bps, 8N1, hardware RTS/CTS. */
#define SL_IOSTREAM_USART_VCOM_BAUDRATE                              115200
#define SL_IOSTREAM_USART_VCOM_PARITY                                usartNoParity
#define SL_IOSTREAM_USART_VCOM_STOP_BITS                             usartStopbits1
#define SL_IOSTREAM_USART_VCOM_FLOW_CONTROL_TYPE                     usartHwFlowControlCtsAndRts
#define SL_IOSTREAM_USART_VCOM_RX_BUFFER_SIZE                        2048
#define SL_IOSTREAM_USART_VCOM_CONVERT_BY_DEFAULT_LF_TO_CRLF         0
#define SL_IOSTREAM_USART_VCOM_RESTRICT_ENERGY_MODE_TO_ALLOW_RECEPTION 1

/* ZBT-1 USART0 pinout: TX=PA6, RX=PA5, RTS=PB0, CTS=PB1 */
#define SL_IOSTREAM_USART_VCOM_PERIPHERAL                            USART0
#define SL_IOSTREAM_USART_VCOM_PERIPHERAL_NO                         0

#define SL_IOSTREAM_USART_VCOM_TX_PORT                               gpioPortA
#define SL_IOSTREAM_USART_VCOM_TX_PIN                                6

#define SL_IOSTREAM_USART_VCOM_RX_PORT                               gpioPortA
#define SL_IOSTREAM_USART_VCOM_RX_PIN                                5

#define SL_IOSTREAM_USART_VCOM_RTS_PORT                              gpioPortB
#define SL_IOSTREAM_USART_VCOM_RTS_PIN                               0

#define SL_IOSTREAM_USART_VCOM_CTS_PORT                              gpioPortB
#define SL_IOSTREAM_USART_VCOM_CTS_PIN                               1

#endif /* SL_IOSTREAM_USART_VCOM_CONFIG_H */
