#!/bin/bash
# SYNDRAKON / SENTINEL-AGENTIC-SOC — active-response YARA (agent)
# Déclenché par le FIM à l'ajout/modification d'un fichier : scanne le fichier
# et écrit chaque correspondance dans active-responses.log (lue par le manager).

read INPUT_JSON
FILENAME=$(echo "$INPUT_JSON" | jq -r .parameters.alert.syscheck.path)
YARA_PATH=$(echo "$INPUT_JSON" | jq -r .parameters.extra_args[1])
YARA_RULES=$(echo "$INPUT_JSON" | jq -r .parameters.extra_args[3])
LOG_FILE="/var/ossec/logs/active-responses.log"

# Attendre la fin d'écriture du fichier.
size=0
actual_size=$(stat -c %s "${FILENAME}" 2>/dev/null)
while [ "${size}" != "${actual_size}" ]; do
    sleep 1
    size=${actual_size}
    actual_size=$(stat -c %s "${FILENAME}" 2>/dev/null)
done

if [[ "$FILENAME" == "null" ]] || [[ "$YARA_PATH" == "null" ]] || [[ "$YARA_RULES" == "null" ]]; then
    echo "wazuh-yara: ERROR - Argument manquant (active-response)." >> "${LOG_FILE}"
    exit 1
fi

yara_output="$("${YARA_PATH}"/yara -w -r "$YARA_RULES" "$FILENAME")"
if [[ "$yara_output" != "" ]]; then
    while read -r line; do
        echo "wazuh-yara: INFO - Scan result: $line" >> "${LOG_FILE}"
    done <<< "$yara_output"
fi
exit 0
