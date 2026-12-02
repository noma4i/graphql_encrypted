# Raised when issuedAt is outside the permitted window and every other check passed; the controller answers it with X-Server-Time.
class GraphqlEncrypted::Envelope::StaleIssuedAt < ArgumentError
end
