/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef SL_IOSTREAM_EUSART_VCOM_CONFIG_H
#define SL_IOSTREAM_EUSART_VCOM_CONFIG_H

/* Nabu Casa Home Assistant Connect ZBT-2 (EFR32MG24A420F1536IM40)
 * EFR32MG24 <-> ESP32-S3 transparent passthrough UART on EUSART0:
 * 460800 bps, 8N1, FLOW_CTRL_NONE (347 us FIFO margin, zero RXOF overruns). */
#define SL_IOSTREAM_EUSART_VCOM_ENABLE_HIGH_FREQUENCY                  1
#define SL_IOSTREAM_EUSART_VCOM_BAUDRATE                               460800
#define SL_IOSTREAM_EUSART_VCOM_PARITY                                 SL_IOSTREAM_EUSART_UART_NO_PARITY
#define SL_IOSTREAM_EUSART_VCOM_STOP_BITS                              SL_IOSTREAM_EUSART_UART_STOP_BITS_1
#define SL_IOSTREAM_EUSART_VCOM_FLOW_CONTROL_TYPE                      SL_IOSTREAM_EUSART_UART_FLOW_CTRL_NONE
#define SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE                         2048
#define SL_IOSTREAM_EUSART_VCOM_CONVERT_BY_DEFAULT_LF_TO_CRLF          0
#define SL_IOSTREAM_EUSART_VCOM_RESTRICT_ENERGY_MODE_TO_ALLOW_RECEPTION 1

/* ZBT-2 EUSART0 pinout: TX=PA8, RX=PA7, CTS=PA5, RTS=PA0 */
#define SL_IOSTREAM_EUSART_VCOM_PERIPHERAL                             EUSART0
#define SL_IOSTREAM_EUSART_VCOM_PERIPHERAL_NO                          0

#define SL_IOSTREAM_EUSART_VCOM_TX_PORT                                SL_GPIO_PORT_A
#define SL_IOSTREAM_EUSART_VCOM_TX_PIN                                 8

#define SL_IOSTREAM_EUSART_VCOM_RX_PORT                                SL_GPIO_PORT_A
#define SL_IOSTREAM_EUSART_VCOM_RX_PIN                                 7

#define SL_IOSTREAM_EUSART_VCOM_CTS_PORT                               SL_GPIO_PORT_A
#define SL_IOSTREAM_EUSART_VCOM_CTS_PIN                                5

#define SL_IOSTREAM_EUSART_VCOM_RTS_PORT                               SL_GPIO_PORT_A
#define SL_IOSTREAM_EUSART_VCOM_RTS_PIN                                0

#endif /* SL_IOSTREAM_EUSART_VCOM_CONFIG_H */
