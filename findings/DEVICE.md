# Findings

Every line needs a source: the address in the program, or "seen on the device". Mark each as **certain**, **likely** or **open**.
Describe results in your own words. Do not copy program code or long texts of Venta into this file, so that it can be published.

## Device

| | Value | Source | Certainty |
|---|---|---|---|
| Model on the label | | | open |
| Version of the Venta Original Firmware | | | open |
| SHA-256 of the program | | | open |
| Memory layout same as AH510 | | report | open |
| Way back available | | report | open |
| Additional functions (air purifier, UV, second motor, ...) | | | open |

## Pins

| Pin | Direction, level | Function | Source | Certainty | AH510 |
|---|---|---|---|---|---|
| | | fan on or off | | open | GPIO27, pulse of 50 ms |
| | | next fan speed | | open | GPIO32, pulse of 50 ms |
| | | fan is running | | open | GPIO23, active low |
| | | speed 1 / 2 / 3 | | open | GPIO19 / 18 / 17, active low |
| | | water is missing | | open | GPIO13, active low |
| | | housing is open | | open | GPIO35, active low |
| | | key was touched | | open | GPIO34 |
| | | display light running / standby | | open | GPIO4 / GPIO12, PWM 5 kHz |
| | | I²C data / clock | | open | GPIO21 / GPIO22 |
| | | anything the AH510 does not have | | open | |

## I²C

| Address | Part | Use | Source | Certainty | AH510 |
|---|---|---|---|---|---|
| | display and keys | | | open | 0x38 |
| | humidity and temperature | | | open | 0x70, SHTC3 |

## Protection of the fan

When does the program stop the fan, how fast, and what does it need to start again?

## Differences to the AH510

## Open questions, and how to answer them safely

