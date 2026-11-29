package exemple;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class ItemController {
    @GetMapping("/items")
    public String list() {
        return "[]";
    }

    @PostMapping(value = "/items")
    public String create() {
        return "{}";
    }
}
