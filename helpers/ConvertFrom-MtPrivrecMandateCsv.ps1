function ConvertFrom-MtPrivrecMandateCsv {
    <#
    .SYNOPSIS
    Reads the approved CSV text without reading a file or silently dropping extra fields.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text)

    $reader = [IO.StringReader]::new($Text.TrimStart([char]0xFEFF))
    $parser = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($reader)
    $parser.SetDelimiters(',')
    $parser.HasFieldsEnclosedInQuotes = $true
    $row = 0
    try {
        $columns = $parser.ReadFields()
        $seen = @{}
        foreach ($name in $columns) {
            if (!$name -or $seen.ContainsKey($name) -or $name -notin 'Subject','Right','Scope','Mode','From','Until','Descendants') {
                throw 'The CSV header has an empty, duplicate or unknown column name. Separate columns with commas.'
            }
            $seen[$name] = $true
        }
        if (!$seen.Subject -or !$seen.Right -or !$seen.Scope) { throw 'CSV requires Subject, Right and Scope.' }
        while (!$parser.EndOfData) {
            $row++
            $fields = $parser.ReadFields()
            if ($fields.Count -ne $columns.Count) { throw "CSV record $row does not have the same number of fields as the header." }
            $record = [ordered]@{}
            for ($i = 0; $i -lt $columns.Count; $i++) { $record[$columns[$i]] = $fields[$i] }
            [pscustomobject]$record
        }
        if (!$row) { throw 'The CSV has no approvals. Verify the export before reviewing access.' }
    } catch [Microsoft.VisualBasic.FileIO.MalformedLineException] {
        throw "Malformed CSV near record $row."
    } finally {
        $parser.Dispose()
        $reader.Dispose()
    }
}
